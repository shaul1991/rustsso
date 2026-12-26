//! The production [`ChangeApplier`]: writes an approved plan to the live `realms` and
//! `clients` tables of PostgreSQL 16.
//!
//! [`HitlGateService::execute_approved_change`](crate::HitlGateService::execute_approved_change)
//! calls it inside the transaction that holds the request row `FOR UPDATE`, consumes the
//! approval, records the `reconcile_snapshots` row and appends the audit event. Everything
//! this applier writes goes through that connection, so it commits with them or not at all.
//!
//! Before it writes, the applier judges the request again on its own, from the locked row,
//! and binds the plan it was handed to that row: see [`PgChangeApplier`]. It writes realms
//! and apps; any other change is refused before the first statement. A create never
//! overwrites and an update or delete only touches the exact row the plan was computed
//! against (same realm, same fingerprint), so live rows that drifted from the applied
//! configuration fail the execution with `target_mismatch`. The columns themselves are
//! compared, under the row lock: a row edited by hand keeps its `config_sha256`.
//!
//! Called outside the gate, it consumes the approval itself and appends its own audit event,
//! so one request is applied at most once on every path. Only the gate records the
//! `reconcile_snapshots` row; it is the supported way to execute a change.
//!
//! The connection's role must be the configuration-apply role: a member of
//! `rustsso_realm_admin` that additionally holds `INSERT, UPDATE` on `realms`. `clients` is
//! under forced row-level security, so each app is written with `app.realm_id` set to the
//! app's realm for the duration of the statement, and the caller's realm is restored after.

use std::collections::{BTreeMap, BTreeSet};

use serde::Serialize;
use serde_json::{Value, json};
use sqlx::PgConnection;
use sso_domain::Sha256Hex;
use sso_policy::model::{AppConfig, RealmConfig, SCHEMA_VERSION};
use sso_policy::{Change, ChangeAction, ConfigBundle, Plan, ResourceKind};
use sso_storage::{AuditOutcome, NewAuditEvent, append_audit_event};
use uuid::Uuid;

use crate::authority::{Operators, PERMISSION_POLICY_APPLY_APPROVE};
use crate::change::{diff_sha256, required_approvals};
use crate::gate::{ChangeApplier, digests_equal, requester_subs};

/// Applies one approved `policy_apply` request.
///
/// Bound to the request and to the digest the executor confirmed. Inside the caller's
/// transaction it locks the request row `FOR UPDATE` and refuses, with the code in front of
/// the message, unless all of this holds:
///
/// - `request_not_found` / `not_policy_apply`: the row is a `policy_apply` request of the realm;
/// - `already_applied`: neither a `reconcile_snapshots` row nor a `hitl.change_applied` audit
///   event records an execution of it;
/// - `not_approved`: its status is `approved`, or `executed` by the gate in this very
///   transaction (an execution that committed earlier always left the audit event);
/// - `expired`: `expires_at > clock_timestamp()`;
/// - `stale_digest`: the stored `diff_sha256` equals the expected one, in constant time;
/// - `digest_mismatch`: the plan handed to [`ChangeApplier::apply`], hashed with the
///   manifest the request recorded, yields the stored `diff_sha256`, and the bundle carries
///   exactly the resource fingerprints that plan names. A plan or bundle of any other
///   request, however well approved, is not applied under this one;
/// - `quorum_not_met`: enough approvers are active people holding
///   [`PERMISSION_POLICY_APPLY_APPROVE`], none a requester and none a non-human identity
///   (`SEC-24`): two for a plan that deletes or touches a realm, one otherwise;
/// - `unsupported_change`: every change of the plan is one this applier can write.
///
/// It then moves an `approved` request to `executed` (the gate has done so already), writes
/// the changes and appends the `hitl.change_applied` audit event, all in that transaction.
/// Any refusal, and any statement the database rejects, is an error: the caller rolls back
/// and the approval stays as it was.
#[derive(Debug, Clone)]
pub struct PgChangeApplier {
    request_id: Uuid,
    expected: Sha256Hex,
}

impl PgChangeApplier {
    /// An applier for `request_id`, executing the change whose digest is
    /// `expected_diff_sha256`.
    ///
    /// # Errors
    ///
    /// [`crate::Error::InvalidArgument`] if the digest is not 64 lowercase hex digits.
    pub fn for_request(request_id: Uuid, expected_diff_sha256: &str) -> Result<Self, crate::Error> {
        let expected = Sha256Hex::new(expected_diff_sha256).map_err(|_| {
            crate::Error::InvalidArgument("expected_diff_sha256 must be a SHA-256 digest")
        })?;
        Ok(Self {
            request_id,
            expected,
        })
    }

    async fn run(
        &self,
        conn: &mut PgConnection,
        bundle: &ConfigBundle,
        plan: &Plan,
    ) -> Result<(), Refusal> {
        if let Some(change) = plan.changes.iter().find(|change| !supported(change)) {
            let (action, resource) = (change.action, &change.resource);
            return Err(format!("unsupported_change: cannot {action:?} {resource}").into());
        }
        let status = self.reverify(conn, bundle, plan).await?;
        if status == "approved" {
            let consumed = sqlx::query(
                "UPDATE hitl_approval_requests SET status = 'executed' \
                 WHERE realm_id = app_realm_id() AND request_id = $1 \
                   AND status = 'approved' AND expires_at > clock_timestamp()",
            )
            .bind(self.request_id)
            .execute(&mut *conn)
            .await?;
            if consumed.rows_affected() != 1 {
                return Err("expired: the approval has expired".into());
            }
        }

        let home: Option<String> = sqlx::query_scalar("SELECT app_realm_id()")
            .fetch_one(&mut *conn)
            .await?;
        let home = home.ok_or("no realm context")?;
        for change in &plan.changes {
            write(conn, bundle, change).await?;
        }
        enter_realm(conn, &home).await?;
        let event = NewAuditEvent {
            tenant_id: None,
            subject_sub: None,
            actor_sub: Some("pg_change_applier"),
            auth_method: "config_apply",
            event_type: APPLIED_EVENT,
            outcome: AuditOutcome::Allow,
            ip_country: None,
            metadata: json!({
                "request_id": self.request_id,
                "diff_sha256": self.expected.as_str(),
                "config_sha256": plan.config_sha256,
                "change_count": plan.changes.len(),
            }),
        };
        let appended = append_audit_event(conn, &event).await;
        appended.map_err(|err| format!("audit: {err}"))?;
        Ok(())
    }

    /// Locks the request row and judges it; see the type's documentation. Returns its status.
    async fn reverify(
        &self,
        conn: &mut PgConnection,
        bundle: &ConfigBundle,
        plan: &Plan,
    ) -> Result<String, Refusal> {
        let row: Option<(String, String, String, Vec<Uuid>, bool, Value)> = sqlx::query_as(
            "SELECT action_kind, diff_sha256, status, approved_by_subs, \
                    expires_at > clock_timestamp(), target_summary \
             FROM hitl_approval_requests \
             WHERE realm_id = app_realm_id() AND request_id = $1 FOR UPDATE",
        )
        .bind(self.request_id)
        .fetch_optional(&mut *conn)
        .await?;
        let Some((kind, stored, status, approved_by_subs, unexpired, summary)) = row else {
            return Err("request_not_found: no such approval request in this realm".into());
        };
        let applied_before: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM reconcile_snapshots WHERE summary->>'request_id' = $1) \
                 OR EXISTS (SELECT 1 FROM audit_events WHERE realm_id = app_realm_id() \
                            AND event_type = $2 AND metadata->>'request_id' = $1)",
        )
        .bind(self.request_id.to_string())
        .bind(APPLIED_EVENT)
        .fetch_one(&mut *conn)
        .await?;
        // What the plan in hand hashes to under the manifest this request recorded.
        let manifest = summary.get("raw_manifest_sha256").and_then(Value::as_str);
        let handed = manifest
            .filter(|_| bundle_carries(bundle, plan))
            .map(|manifest| diff_sha256(plan, manifest));
        let handed = handed.as_ref().map_or("", Sha256Hex::as_str);
        self.judge_state(&kind, &stored, handed, &status, unexpired, applied_before)?;

        let requesters = requester_subs(&summary)
            .ok_or("quorum_not_met: the request does not name its requesters")?;
        let named: BTreeSet<Uuid> = approved_by_subs.into_iter().collect();
        let operators = Operators::load(conn, &named)
            .await
            .map_err(|err| err.to_string())?;
        let counted = named
            .iter()
            .filter(|sub| !requesters.contains(sub))
            .filter(|sub| operators.holds(**sub, PERMISSION_POLICY_APPLY_APPROVE))
            .count();
        if counted < required_approvals(plan) {
            return Err("quorum_not_met: not enough distinct human approvers".into());
        }
        Ok(status)
    }

    fn judge_state(
        &self,
        kind: &str,
        stored_diff_sha256: &str,
        handed_diff_sha256: &str,
        status: &str,
        unexpired: bool,
        applied_before: bool,
    ) -> Result<(), &'static str> {
        if kind != "policy_apply" {
            return Err("not_policy_apply: not a configuration change request");
        }
        if applied_before {
            return Err("already_applied: the request was applied before");
        }
        if status != "approved" && status != "executed" {
            return Err("not_approved: the request is not in the approved state");
        }
        if !unexpired {
            return Err("expired: the approval has expired");
        }
        if !digests_equal(stored_diff_sha256, self.expected.as_str()) {
            return Err("stale_digest: the approved change is not the expected one");
        }
        if !digests_equal(stored_diff_sha256, handed_diff_sha256) {
            return Err("digest_mismatch: the plan to apply is not the approved change");
        }
        Ok(())
    }
}

/// Audit event the applier appends for every change it wrote.
const APPLIED_EVENT: &str = "hitl.change_applied";

/// Whether `bundle` is the configuration `plan` leads to: the same bundle fingerprint, and
/// for every resource the plan creates or updates the fingerprint the plan names.
fn bundle_carries(bundle: &ConfigBundle, plan: &Plan) -> bool {
    let (Ok(config), Ok(resources)) = (bundle.config_sha256(), bundle.fingerprints()) else {
        return false;
    };
    let written = |change: &Change| change.action != ChangeAction::Delete;
    config == plan.config_sha256
        && plan
            .changes
            .iter()
            .filter(|change| written(change))
            .all(|change| {
                change.after_sha256.is_some()
                    && resources.get(&change.resource) == change.after_sha256.as_ref()
            })
}

impl ChangeApplier for PgChangeApplier {
    async fn apply(
        &self,
        conn: &mut PgConnection,
        bundle: &ConfigBundle,
        plan: &Plan,
    ) -> Result<(), String> {
        let applied = self.run(conn, bundle, plan).await;
        applied.map_err(|refusal| refusal.0)
    }
}

/// Realms are created and updated, never deleted: their subjects and audit trail hang off
/// them. Apps are created, updated and deleted. Partners and non-human identities are not
/// written by this applier yet.
fn supported(change: &Change) -> bool {
    match change.resource.kind {
        ResourceKind::Realm => change.action != ChangeAction::Delete,
        ResourceKind::App => true,
        ResourceKind::Partner | ResourceKind::Nhi => false,
    }
}

/// Why nothing was applied: a refusal code and message, or the database's own error.
struct Refusal(String);

impl From<sqlx::Error> for Refusal {
    fn from(err: sqlx::Error) -> Self {
        Self(format!("database: {err}"))
    }
}

impl From<&'static str> for Refusal {
    fn from(reason: &'static str) -> Self {
        Self(reason.to_owned())
    }
}

impl From<String> for Refusal {
    fn from(reason: String) -> Self {
        Self(reason)
    }
}

/// The database spelling of a unit enum of the declaration (`workforce_admin`, ...).
fn code<T: Serialize>(value: &T) -> Result<String, Refusal> {
    match serde_json::to_value(value) {
        Ok(Value::String(code)) => Ok(code),
        _ => Err("unsupported_change: a declared value has no database spelling".into()),
    }
}

fn json<T: Serialize>(value: &T) -> Result<Value, Refusal> {
    Ok(serde_json::to_value(value).map_err(|err| format!("unsupported_change: {err}"))?)
}

fn int(value: u32) -> Result<i32, Refusal> {
    Ok(i32::try_from(value).map_err(|_| "unsupported_change: a declared number is too large")?)
}

/// Row-level security scope of the following statements, until the transaction ends.
async fn enter_realm(conn: &mut PgConnection, realm: &str) -> Result<(), Refusal> {
    sqlx::query("SELECT set_config('app.realm_id', $1, true)")
        .bind(realm)
        .execute(conn)
        .await?;
    Ok(())
}

async fn write(
    conn: &mut PgConnection,
    bundle: &ConfigBundle,
    change: &Change,
) -> Result<(), Refusal> {
    let id = change.resource.id.as_str();
    let missing = || format!("digest_mismatch: {} is incomplete", change.resource);
    let before = change.before_sha256.as_deref();
    let written = match (change.resource.kind, change.action) {
        (ResourceKind::Realm, ChangeAction::Create) => {
            write_realm(conn, bundle.realms.get(id).ok_or_else(missing)?, true).await?
        }
        (ResourceKind::Realm, ChangeAction::Update) => {
            // The row is locked and must still be what the plan was computed against.
            let live = live_realm_sha256(conn, id).await?;
            if live.as_deref() == Some(before.ok_or_else(missing)?) {
                write_realm(conn, bundle.realms.get(id).ok_or_else(missing)?, false).await?
            } else {
                0
            }
        }
        (ResourceKind::App, ChangeAction::Create) => {
            let sha = change.after_sha256.as_deref().ok_or_else(missing)?;
            write_client(conn, bundle.apps.get(id).ok_or_else(missing)?, sha, None).await?
        }
        (ResourceKind::App, ChangeAction::Update) => {
            let sha = change.after_sha256.as_deref().ok_or_else(missing)?;
            let app = bundle.apps.get(id).ok_or_else(missing)?;
            let before = before.ok_or_else(missing)?;
            if live_client_is(conn, &app.realm, id, before, Some(app)).await? {
                write_client(conn, app, sha, Some(before)).await?
            } else {
                0
            }
        }
        (ResourceKind::App, ChangeAction::Delete) => {
            delete_client(conn, id, before.ok_or_else(missing)?).await?
        }
        _ => return Err(format!("unsupported_change: {}", change.resource).into()),
    };
    if written == 1 {
        Ok(())
    } else {
        let resource = &change.resource;
        Err(format!("target_mismatch: {resource} is not the live row the plan was made for").into())
    }
}

/// Locks the live realm row and returns the fingerprint its columns have as a declaration,
/// or `None` if there is no such row or it is not a valid declaration. Every field of a
/// realm declaration is a column, so this equals the applied fingerprint unless the row was
/// changed outside an apply.
async fn live_realm_sha256(
    conn: &mut PgConnection,
    realm_id: &str,
) -> Result<Option<String>, Refusal> {
    let row: Option<Value> = sqlx::query_scalar(
        "SELECT jsonb_build_object('schema_version', $2::int, 'realm_id', realm_id, \
             'kind', kind, 'mfa_policy', mfa_policy, 'session_idle_sec', session_idle_sec, \
             'prevent_email_merge', prevent_email_merge, \
             'allow_self_recovery', allow_self_recovery, \
             'impersonation_max_sec', impersonation_max_sec, 'sms_daily_cap', sms_daily_cap) \
         FROM realms WHERE realm_id = $1 FOR UPDATE",
    )
    .bind(realm_id)
    .bind(int(SCHEMA_VERSION)?)
    .fetch_optional(conn)
    .await?;
    let Some(Ok(live)) = row.map(serde_json::from_value::<RealmConfig>) else {
        return Ok(None);
    };
    let live = ConfigBundle {
        realms: BTreeMap::from([(realm_id.to_owned(), live)]),
        ..ConfigBundle::default()
    };
    Ok(live
        .fingerprints()
        .ok()
        .and_then(|all| all.into_values().next()))
}

/// Inserts the realm (`create`) or updates the existing one; never both. Returns the rows
/// written. An insert over an existing realm is a primary key violation.
async fn write_realm(
    conn: &mut PgConnection,
    realm: &RealmConfig,
    create: bool,
) -> Result<u64, Refusal> {
    let sql = if create {
        "INSERT INTO realms (realm_id, kind, mfa_policy, session_idle_sec, prevent_email_merge, \
                             allow_self_recovery, impersonation_max_sec, sms_daily_cap) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8)"
    } else {
        "UPDATE realms SET (kind, mfa_policy, session_idle_sec, prevent_email_merge, \
                            allow_self_recovery, impersonation_max_sec, sms_daily_cap) \
                         = ($2, $3, $4, $5, $6, $7, $8) WHERE realm_id = $1"
    };
    let written = sqlx::query(sql)
        .bind(&realm.realm_id)
        .bind(code(&realm.kind)?)
        .bind(code(&realm.mfa_policy)?)
        .bind(int(realm.session_idle_sec)?)
        .bind(realm.prevent_email_merge)
        .bind(realm.allow_self_recovery)
        .bind(int(realm.impersonation_max_sec)?)
        .bind(int(realm.sms_daily_cap)?)
        .execute(conn)
        .await?;
    Ok(written.rows_affected())
}

/// The columns of a client that its declaration decides, as a JSON object. `write_client`
/// writes exactly these.
const LIVE_CLIENT: &str = "SELECT jsonb_build_object('tier', tier, 'audience', audience, \
         'redirect_uris', redirect_uris, 'backchannel_logout_uri', backchannel_logout_uri, \
         'allowed_scopes', allowed_scopes, 'allowed_exchange_auds', allowed_exchange_auds, \
         'pairwise_sector', pairwise_sector, 'region_policy', region_policy_json, \
         'auth_methods', auth_methods, 'verification_requirements', verification_rules, \
         'access_token_ttl_sec', access_ttl_sec) \
     FROM clients WHERE client_id = $1 AND realm_id = $2 AND config_sha256 = $3 FOR UPDATE";

/// The target audiences `app` may exchange a token for: none unless exchange is enabled.
fn exchange_auds(app: &AppConfig) -> BTreeSet<String> {
    let exchange = &app.oidc.token_exchange;
    let allowed = exchange
        .enabled
        .then_some(&exchange.allowed_target_audiences);
    allowed.cloned().unwrap_or_default()
}

/// [`LIVE_CLIENT`] as `write_client` leaves it for `app`.
fn declared_client(app: &AppConfig) -> Value {
    json!({
        "tier": app.tier, "audience": app.oidc.audience,
        "redirect_uris": app.oidc.redirect_uris,
        "backchannel_logout_uri": app.oidc.backchannel_logout_uri,
        "allowed_scopes": app.oidc.allowed_scopes,
        "allowed_exchange_auds": exchange_auds(app),
        "pairwise_sector": app.oidc.pairwise_sector, "region_policy": app.region_policy,
        "auth_methods": app.auth_methods,
        "verification_requirements": app.verification_requirements,
        "access_token_ttl_sec": app.oidc.access_token_ttl_sec,
    })
}

fn app_sha256(app: AppConfig) -> Option<String> {
    let bundle = ConfigBundle {
        apps: BTreeMap::from([(app.app_id.clone(), app)]),
        ..ConfigBundle::default()
    };
    bundle.fingerprints().ok()?.into_values().next()
}

/// `app` with every field that has a column taken from `live`, or `None` if that is no
/// declaration.
fn overlaid(app: &AppConfig, live: &Value) -> Option<AppConfig> {
    let mut declared = serde_json::to_value(app).ok()?;
    for (field, value) in live.as_object()? {
        let at = match field.as_str() {
            "allowed_exchange_auds" => continue,
            "tier" | "region_policy" | "auth_methods" | "verification_requirements" => {
                &mut declared[field]
            }
            _ => &mut declared["oidc"][field],
        };
        *at = value.clone();
    }
    // The column does not say what a disabled exchange would allow.
    if app.oidc.token_exchange.enabled {
        declared["oidc"]["token_exchange"]["allowed_target_audiences"] =
            live["allowed_exchange_auds"].clone();
    }
    let declared: AppConfig = serde_json::from_value(declared).ok()?;
    (live["allowed_exchange_auds"] == json!(exchange_auds(&declared))).then_some(declared)
}

/// Locks the client `id` of `realm` and says whether its columns are what the declaration
/// with the fingerprint `before` puts there.
///
/// That declaration is in the last applied snapshot, if an execution recorded it, and counts
/// only with that fingerprint. A client from before that (written by hand, say) has none.
/// Then the live columns, completed by the fields of `after` that have no column, must have
/// the fingerprint; if the change alters such a field too, nothing vouches for the row and it
/// is refused. A deletion has no `after`: the stored fingerprint is all there is to compare.
async fn live_client_is(
    conn: &mut PgConnection,
    realm: &str,
    id: &str,
    before: &str,
    after: Option<&AppConfig>,
) -> Result<bool, Refusal> {
    let recorded: Option<Option<Value>> = sqlx::query_scalar(
        "SELECT summary->'apps'->$1 FROM reconcile_snapshots WHERE status = 'applied' \
         ORDER BY applied_at DESC, snapshot_id DESC LIMIT 1",
    )
    .bind(id)
    .fetch_optional(&mut *conn)
    .await?;
    let recorded = recorded.flatten();
    let recorded = recorded.and_then(|app| serde_json::from_value::<AppConfig>(app).ok());
    let is_before = |app: &AppConfig| app_sha256(app.clone()).as_deref() == Some(before);

    enter_realm(conn, realm).await?;
    let live = sqlx::query_scalar(LIVE_CLIENT).bind(id).bind(realm);
    let live: Option<Value> = live.bind(before).fetch_optional(conn).await?;
    let Some(live) = live else {
        return Ok(false);
    };
    Ok(match (recorded.filter(is_before), after) {
        (Some(app), _) => declared_client(&app) == live,
        (None, Some(after)) => overlaid(after, &live).is_some_and(|app| is_before(&app)),
        (None, None) => true,
    })
}

/// Writes the client of `app` in the app's realm and returns the rows written.
///
/// Without `before` it is a plain insert: a client of that id in any realm is a primary key
/// violation, never an overwrite. With `before`, the fingerprint the plan was computed
/// against, it updates the row of that id, realm and fingerprint and no other.
async fn write_client(
    conn: &mut PgConnection,
    app: &AppConfig,
    config_sha256: &str,
    before: Option<&str>,
) -> Result<u64, Refusal> {
    let list = |set: &BTreeSet<String>| set.iter().cloned().collect::<Vec<_>>();
    let sql = if before.is_none() {
        "INSERT INTO clients (client_id, realm_id, tier, audience, redirect_uris, \
                              backchannel_logout_uri, allowed_scopes, allowed_exchange_auds, \
                              pairwise_sector, region_policy_json, auth_methods, \
                              verification_rules, access_ttl_sec, config_sha256, updated_at) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, clock_timestamp())"
    } else {
        "UPDATE clients SET (tier, audience, redirect_uris, backchannel_logout_uri, \
                             allowed_scopes, allowed_exchange_auds, pairwise_sector, \
                             region_policy_json, auth_methods, verification_rules, \
                             access_ttl_sec, config_sha256, updated_at) \
                          = ($3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, clock_timestamp()) \
         WHERE client_id = $1 AND realm_id = $2 AND config_sha256 = $15"
    };
    enter_realm(conn, &app.realm).await?;
    let mut query = sqlx::query(sql)
        .bind(&app.app_id)
        .bind(&app.realm)
        .bind(code(&app.tier)?)
        .bind(&app.oidc.audience)
        .bind(list(&app.oidc.redirect_uris))
        .bind(&app.oidc.backchannel_logout_uri)
        .bind(list(&app.oidc.allowed_scopes))
        .bind(list(&exchange_auds(app)))
        .bind(&app.oidc.pairwise_sector)
        .bind(json(&app.region_policy)?)
        .bind(list(&app.auth_methods))
        .bind(json(&app.verification_requirements)?)
        .bind(int(app.oidc.access_token_ttl_sec)?)
        .bind(config_sha256);
    if let Some(before) = before {
        query = query.bind(before);
    }
    Ok(query.execute(conn).await?.rows_affected())
}

/// Deletes the client the plan was computed against and returns the rows deleted.
///
/// A deleted app is no longer in the bundle, so its realm comes from the applied snapshot
/// the plan was computed against: the gate records `app_realms` with every execution. The
/// statement runs in that realm and matches `realm_id` and `before`, the fingerprint of the
/// applied declaration, on a row that [`live_client_is`] vouches for. A client of that id
/// that was moved to another realm, changed since, or whose realm no snapshot records is not
/// touched, and the caller fails on the zero count.
async fn delete_client(
    conn: &mut PgConnection,
    client_id: &str,
    before: &str,
) -> Result<u64, Refusal> {
    let realm: Option<Option<String>> = sqlx::query_scalar(
        "SELECT summary->'app_realms'->>$1 FROM reconcile_snapshots WHERE status = 'applied' \
         ORDER BY applied_at DESC, snapshot_id DESC LIMIT 1",
    )
    .bind(client_id)
    .fetch_optional(&mut *conn)
    .await?;
    let Some(realm) = realm.flatten() else {
        return Ok(0);
    };
    if !live_client_is(conn, &realm, client_id, before, None).await? {
        return Ok(0);
    }
    let delete = sqlx::query(
        "DELETE FROM clients WHERE client_id = $1 AND realm_id = $2 AND config_sha256 = $3",
    );
    let delete = delete.bind(client_id).bind(&realm).bind(before);
    Ok(delete.execute(conn).await?.rows_affected())
}

#[cfg(test)]
mod tests {
    use sso_policy::ResourceKey;

    use super::*;

    fn change(kind: ResourceKind, action: ChangeAction) -> Change {
        Change {
            resource: ResourceKey::new(kind, "x"),
            action,
            before_sha256: None,
            after_sha256: None,
        }
    }

    #[test]
    fn only_realm_and_app_changes_are_written() {
        use ChangeAction::{Create, Delete, Update};
        for action in [Create, Update, Delete] {
            assert!(supported(&change(ResourceKind::App, action)));
            assert!(!supported(&change(ResourceKind::Partner, action)));
            assert!(!supported(&change(ResourceKind::Nhi, action)));
        }
        assert!(supported(&change(ResourceKind::Realm, Create)));
        assert!(supported(&change(ResourceKind::Realm, Update)));
        assert!(!supported(&change(ResourceKind::Realm, Delete)));
    }

    #[test]
    fn the_locked_request_is_judged_fail_closed() {
        let diff = "a".repeat(64);
        let other = "b".repeat(64);
        let applier = PgChangeApplier::for_request(Uuid::nil(), &diff).unwrap();
        let judge = |kind, stored: &str, handed: &str, status, unexpired, applied_before| {
            applier
                .judge_state(kind, stored, handed, status, unexpired, applied_before)
                .map_err(|refusal| refusal.split(':').next().unwrap())
        };
        let ok = |status, unexpired, applied| {
            judge("policy_apply", &diff, &diff, status, unexpired, applied)
        };
        assert_eq!(ok("approved", true, false), Ok(()));
        // The gate consumed the approval in the transaction that is applying it.
        assert_eq!(ok("executed", true, false), Ok(()));
        assert_eq!(ok("executed", true, true), Err("already_applied"));
        assert_eq!(ok("approved", true, true), Err("already_applied"));
        for status in ["pending", "rejected", "expired"] {
            assert_eq!(ok(status, true, false), Err("not_approved"));
        }
        assert_eq!(ok("approved", false, false), Err("expired"));
        let judge = |kind, stored, handed| judge(kind, stored, handed, "approved", true, false);
        assert_eq!(judge("policy_apply", &other, &other), Err("stale_digest"));
        // The request is the expected one, the plan in hand belongs to another change.
        assert_eq!(judge("policy_apply", &diff, &other), Err("digest_mismatch"));
        assert_eq!(judge("policy_apply", &diff, ""), Err("digest_mismatch"));
        assert_eq!(judge("jwks_retire", &diff, &diff), Err("not_policy_apply"));
        assert!(PgChangeApplier::for_request(Uuid::nil(), "not-a-digest").is_err());
    }
}
