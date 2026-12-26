//! The applied configuration as recorded in `reconcile_snapshots`, and the policy-gated plan
//! against it together with the digest an approval is bound to.

use std::collections::BTreeMap;
use std::fmt::Write as _;

use serde::Serialize;
use serde_json::Value;
use sqlx::PgConnection;
use sso_crypto::hash::sha256;
use sso_domain::Sha256Hex;
use sso_policy::{
    ChangeAction, ConfigBundle, Plan, PolicyEvaluator, ResourceKey, ResourceKind, plan_checked,
};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::Error;
use crate::snapshot::{KINDS, VerifiedBundleSnapshot, hex};

/// The configuration the latest `applied` snapshot recorded; empty before the first apply.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct AppliedState {
    /// The snapshot this was read from.
    pub(crate) snapshot_id: Option<Uuid>,
    /// Its bundle fingerprint.
    pub(crate) config_sha256: Option<String>,
    /// Its per-resource fingerprints.
    pub(crate) fingerprints: BTreeMap<ResourceKey, String>,
}

/// Reads the latest applied snapshot.
///
/// The per-resource fingerprints come from the snapshot's `summary.fingerprints` and must
/// hash to its `config_sha256`; a snapshot for which they do not is not planned against.
pub(crate) async fn read_applied(conn: &mut PgConnection) -> Result<AppliedState, Error> {
    let row: Option<(Uuid, String, Value)> = sqlx::query_as(
        "SELECT snapshot_id, config_sha256, summary FROM reconcile_snapshots \
         WHERE status = 'applied' ORDER BY applied_at DESC, snapshot_id DESC LIMIT 1",
    )
    .fetch_optional(conn)
    .await?;
    let Some((snapshot_id, config_sha256, summary)) = row else {
        return Ok(AppliedState::default());
    };
    let fingerprints = parse_fingerprints(&summary).ok_or(Error::AppliedStateUnreadable)?;
    if bundle_sha256(&fingerprints) != config_sha256 {
        return Err(Error::AppliedStateUnreadable);
    }
    Ok(AppliedState {
        snapshot_id: Some(snapshot_id),
        config_sha256: Some(config_sha256),
        fingerprints,
    })
}

fn parse_fingerprints(summary: &Value) -> Option<BTreeMap<ResourceKey, String>> {
    let mut out = BTreeMap::new();
    for (key, sha) in summary.get("fingerprints")?.as_object()? {
        let (dir, id) = key.split_once('/')?;
        let kind = KINDS.into_iter().find(|kind| kind.dir() == dir)?;
        let sha = Sha256Hex::new(sha.as_str()?).ok()?;
        out.insert(ResourceKey::new(kind, id), sha.as_str().to_owned());
    }
    Some(out)
}

/// `summary.fingerprints` of a snapshot, the inverse of [`parse_fingerprints`].
pub(crate) fn fingerprints_json(fingerprints: &BTreeMap<ResourceKey, String>) -> Value {
    fingerprints
        .iter()
        .map(|(key, sha)| (key.to_string(), Value::from(sha.as_str())))
        .collect::<serde_json::Map<_, _>>()
        .into()
}

/// Same derivation as `ConfigBundle::config_sha256`, from fingerprints alone.
fn bundle_sha256(fingerprints: &BTreeMap<ResourceKey, String>) -> String {
    let mut text = String::new();
    for (key, sha) in fingerprints {
        let _ = writeln!(text, "{key} {sha}");
    }
    hex(&sha256(text.as_bytes()))
}

/// A plan that passed every policy, and what approving it takes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PlannedChange {
    /// The changes, ordered by resource.
    pub plan: Plan,
    /// SHA-256 over the paths and raw bytes of every document of the bundle.
    pub raw_manifest_sha256: String,
    /// Digest of exactly these changes and exactly those bytes; see [`diff_sha256`].
    pub diff_sha256: String,
    /// Distinct human approvers the change needs before it may run.
    pub required_approvals: usize,
}

/// Evaluates `desired` and plans it against `applied`. This is the only way a
/// [`PlannedChange`] comes into being, so one exists only for a bundle that passed all rules.
///
/// # Errors
///
/// [`Error::PolicyDenied`] with the rule ids if any rule denies; [`Error::Config`] if the
/// bundle is inconsistent or a policy cannot be evaluated.
pub(crate) fn plan_gated(
    applied: &AppliedState,
    snapshot: &VerifiedBundleSnapshot,
    desired: &ConfigBundle,
    evaluator: &PolicyEvaluator,
    now: OffsetDateTime,
) -> Result<PlannedChange, Error> {
    let plan = plan_checked(
        &applied.fingerprints,
        desired,
        evaluator,
        now.unix_timestamp(),
    )?;
    Ok(PlannedChange {
        diff_sha256: diff_sha256(&plan, snapshot.manifest_sha256())
            .as_str()
            .to_owned(),
        raw_manifest_sha256: snapshot.manifest_sha256().to_owned(),
        required_approvals: required_approvals(&plan),
        plan,
    })
}

/// Digest that binds an approval to one exact change: the manifest of the bundle's raw bytes
/// (see `VerifiedBundleSnapshot::manifest_sha256`), the desired bundle fingerprint, and every
/// changed resource with its action and its fingerprint before and after.
///
/// One changed byte in any document of the bundle, a comment or a space included, changes
/// it. Because it also covers the fingerprints before the change, an approval stops matching
/// once another change has been applied in between.
///
/// # Panics
///
/// Never: the digest is always 64 lowercase hex digits.
#[must_use]
pub fn diff_sha256(plan: &Plan, raw_manifest_sha256: &str) -> Sha256Hex {
    let mut text = format!(
        "rustsso.hitl.policy_apply.v2\nmanifest {raw_manifest_sha256}\nconfig {}\n",
        plan.config_sha256
    );
    for change in &plan.changes {
        let action = match change.action {
            ChangeAction::Create => "create",
            ChangeAction::Update => "update",
            ChangeAction::Delete => "delete",
        };
        let _ = writeln!(
            text,
            "{action} {} {} {}",
            change.resource,
            change.before_sha256.as_deref().unwrap_or("-"),
            change.after_sha256.as_deref().unwrap_or("-"),
        );
    }
    Sha256Hex::new(&hex(&sha256(text.as_bytes()))).expect("64 lowercase hex digits")
}

/// Two approvers for a plan that deletes a resource or touches a realm (its MFA, recovery and
/// impersonation policy); one otherwise.
#[must_use]
pub fn required_approvals(plan: &Plan) -> usize {
    let high_risk = plan.changes.iter().any(|change| {
        change.action == ChangeAction::Delete || change.resource.kind == ResourceKind::Realm
    });
    if high_risk { 2 } else { 1 }
}

#[cfg(test)]
mod tests {
    use serde_json::json;
    use sso_policy::Change;

    use super::*;

    const M: &str = "manifest-a";

    fn change(kind: ResourceKind, id: &str, action: ChangeAction, after: &str) -> Change {
        Change {
            resource: ResourceKey::new(kind, id),
            action,
            before_sha256: None,
            after_sha256: Some(after.repeat(64)),
        }
    }

    fn plan(changes: Vec<Change>) -> Plan {
        Plan {
            config_sha256: "c".repeat(64),
            changes,
        }
    }

    #[test]
    fn diff_digest_is_deterministic_and_covers_every_field() {
        let base = plan(vec![change(
            ResourceKind::App,
            "a",
            ChangeAction::Create,
            "1",
        )]);
        assert_eq!(diff_sha256(&base, M), diff_sha256(&base.clone(), M));
        assert_ne!(diff_sha256(&base, M), diff_sha256(&base, "manifest-b"));

        let mut other_after = base.clone();
        other_after.changes[0].after_sha256 = Some("2".repeat(64));
        let mut other_before = base.clone();
        other_before.changes[0].before_sha256 = Some("1".repeat(64));
        let mut other_action = base.clone();
        other_action.changes[0].action = ChangeAction::Update;
        let mut other_resource = base.clone();
        other_resource.changes[0].resource.id = "b".into();
        let mut other_config = base.clone();
        other_config.config_sha256 = "d".repeat(64);
        let mut extra = base.clone();
        extra
            .changes
            .push(change(ResourceKind::Nhi, "n", ChangeAction::Create, "3"));

        for changed in [
            other_after,
            other_before,
            other_action,
            other_resource,
            other_config,
            extra,
        ] {
            assert_ne!(
                diff_sha256(&base, M),
                diff_sha256(&changed, M),
                "{changed:?}"
            );
        }
    }

    #[test]
    fn deletions_and_realm_changes_need_two_approvers() {
        let app = |action| plan(vec![change(ResourceKind::App, "a", action, "1")]);
        assert_eq!(required_approvals(&app(ChangeAction::Create)), 1);
        assert_eq!(required_approvals(&app(ChangeAction::Update)), 1);
        assert_eq!(required_approvals(&app(ChangeAction::Delete)), 2);
        let realm = plan(vec![change(
            ResourceKind::Realm,
            "admin",
            ChangeAction::Update,
            "1",
        )]);
        assert_eq!(required_approvals(&realm), 2);
    }

    #[test]
    fn snapshot_fingerprints_round_trip_and_reject_garbage() {
        let fingerprints = BTreeMap::from([
            (ResourceKey::new(ResourceKind::App, "a"), "1".repeat(64)),
            (ResourceKey::new(ResourceKind::Realm, "r"), "2".repeat(64)),
        ]);
        let summary = json!({ "fingerprints": fingerprints_json(&fingerprints) });
        assert_eq!(parse_fingerprints(&summary), Some(fingerprints));

        for bad in [
            json!({}),
            json!({ "fingerprints": [] }),
            json!({ "fingerprints": { "apps/a": "nothex" } }),
            json!({ "fingerprints": { "unknown/a": "1".repeat(64) } }),
            json!({ "fingerprints": { "noslash": "1".repeat(64) } }),
        ] {
            assert_eq!(parse_fingerprints(&bad), None, "{bad}");
        }
    }

    #[test]
    fn bundle_digest_matches_the_policy_crate() {
        let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/../../examples/config");
        let bundle = ConfigBundle::load_dir(dir).unwrap();
        assert_eq!(
            bundle_sha256(&bundle.fingerprints().unwrap()),
            bundle.config_sha256().unwrap()
        );
    }
}
