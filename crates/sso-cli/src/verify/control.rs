//! `REQ-12`: the control plane. An agent plans and proposes but changes nothing; people
//! approve one exact change (`diff_sha256`) and execute it once; and when every
//! administrator is locked out, two of three custodians recover one of them.

use std::collections::BTreeSet;
use std::fs;
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::Ed25519KeyPair;
use serde_json::{Value, json};
use sqlx::PgConnection;
use sso_domain::{Actor, ActorChain, ActorKind, Audience, AuthMethod, Principal, RealmId};
use sso_mcp::{
    AllowedRoots, ChangeApplier, ConfigPlanner, Error, HitlGateService,
    PERMISSION_POLICY_APPLY_APPROVE, PERMISSION_POLICY_APPLY_EXECUTE,
};
use sso_policy::{ConfigBundle, Plan, PolicyEvaluator};
use time::{Duration, OffsetDateTime};
use uuid::Uuid;
use zeroize::Zeroizing;

use super::doubles::{Double, Witness};
use super::fixture::{ADMIN, Fixture};
use super::private_dir::PrivateDir;
use super::{Failed, Probe, Step};
use crate::break_glass::{
    Challenge, CustodianKey, CustodianSignature, DeploymentRegistry, IncidentRef, invoke,
};

const INSUFFICIENT_PRIVILEGE: &str = "42501";

/// The applier port of a deployment, standing in for the one that writes the live tables:
/// it counts how often an approved change reached it.
struct CountingApplier(AtomicUsize, Witness);

impl ChangeApplier for CountingApplier {
    fn apply(
        &self,
        _conn: &mut PgConnection,
        _bundle: &ConfigBundle,
        _plan: &Plan,
    ) -> impl Future<Output = Result<(), String>> + Send {
        self.1.used();
        self.0.fetch_add(1, Ordering::SeqCst);
        std::future::ready(Ok(()))
    }
}

/// A copy of the configuration in `from` as `name` below `scratch`: its path.
fn copy_config(scratch: &PrivateDir, from: &Path, name: &str) -> Result<String, Failed> {
    const CHECK: &str = "the reference configuration is copied";
    let to = scratch.copy_config(from, name).step(CHECK)?;
    to.to_str().map(str::to_owned).step(CHECK)
}

fn person(fx: &Fixture, sub: Uuid) -> Result<Principal, Failed> {
    const CHECK: &str = "a caller is described";
    fx.doubles.stand_in(Double::Principal, ());
    Ok(Principal {
        sub,
        act: None,
        realm: RealmId::new(ADMIN).step(CHECK)?,
        tenant_id: None,
        aud: Audience::new("api:sso").step(CHECK)?,
        scopes: BTreeSet::new(),
        auth_method: AuthMethod::Passkey,
        imp_ro: false,
    })
}

/// A new administrator holding `permissions` in a unit of the admin realm.
async fn operator(fx: &Fixture, permissions: &[&str]) -> Result<Principal, Failed> {
    const CHECK: &str = "an operator is created";
    let sub = fx.subject(ADMIN).await?;
    let tenant = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO tenants (tenant_id, realm_id, kind, home_region, status) \
         VALUES ($1, $2, 'internal_unit', 'KR', 'active')",
    )
    .bind(tenant)
    .bind(ADMIN)
    .execute(&fx.owner)
    .await
    .step(CHECK)?;
    let permissions: Vec<String> = permissions.iter().map(|p| (*p).to_owned()).collect();
    sqlx::query(
        "INSERT INTO tenant_memberships \
             (membership_id, realm_id, tenant_id, sub, app_id, role_key, permissions, \
              granted_by_sub) \
         VALUES ($1, $2, $3, $4, 'sso-admin', 'config-operator', $5, $4)",
    )
    .bind(Uuid::now_v7())
    .bind(ADMIN)
    .bind(tenant)
    .bind(sub)
    .bind(permissions)
    .execute(&fx.owner)
    .await
    .step(CHECK)?;
    person(fx, sub)
}

/// Records the configuration in `dir` as the latest applied state.
async fn record_applied(fx: &Fixture, dir: &Path) -> Result<(), Failed> {
    const CHECK: &str = "the applied state is recorded";
    let bundle = ConfigBundle::load_dir(dir).step(CHECK)?;
    let fingerprints: serde_json::Map<String, Value> = bundle
        .fingerprints()
        .step(CHECK)?
        .into_iter()
        .map(|(key, sha)| (key.to_string(), Value::from(sha)))
        .collect();
    sqlx::query(
        "INSERT INTO reconcile_snapshots \
             (snapshot_id, source_ref, config_sha256, status, summary, applied_by, applied_at) \
         VALUES ($1, 'verify:baseline', $2, 'applied', $3, 'verify', clock_timestamp())",
    )
    .bind(Uuid::now_v7())
    .bind(bundle.config_sha256().step(CHECK)?)
    .bind(json!({ "fingerprints": fingerprints }))
    .execute(&fx.owner)
    .await
    .step(CHECK)?;
    Ok(())
}

#[expect(
    clippy::too_many_lines,
    reason = "one requirement, checked step by step"
)]
async fn control_plane(fx: &Fixture, probe: &mut Probe) -> Result<(), Failed> {
    const CHECK: &str = "the control plane is configured";
    // Dropped, and with it every copy, however this function is left.
    let scratch = PrivateDir::create().step("a private scratch directory is created")?;
    let roots = AllowedRoots::new([scratch.path()]).step(CHECK)?;
    let evaluator = PolicyEvaluator::new().step(CHECK)?;
    let planner =
        ConfigPlanner::new(fx.app.clone(), roots.clone(), evaluator.clone(), 3600).step(CHECK)?;
    let gate = HitlGateService::new(fx.realm_admin.clone(), fx.ledger.clone(), roots, evaluator);
    record_applied(fx, &fx.config_dir).await?;

    let mut agent = person(fx, fx.subject(ADMIN).await?)?;
    agent.auth_method = AuthMethod::OidcJwt;
    agent.act = Some(
        ActorChain::new(vec![Actor {
            sub: Uuid::now_v7(),
            kind: ActorKind::AiAgent,
        }])
        .step("an actor chain is valid")?,
    );
    let first = operator(fx, &[PERMISSION_POLICY_APPLY_APPROVE]).await?;
    let second = operator(fx, &[PERMISSION_POLICY_APPLY_APPROVE]).await?;
    let executor = operator(fx, &[PERMISSION_POLICY_APPLY_EXECUTE]).await?;

    // Reading and planning.
    let reference = copy_config(&scratch, &fx.config_dir, "reference")?;
    let drift = planner
        .detect_drift(&agent, &reference)
        .await
        .step("drift is detected")?;
    probe.ensure(
        !drift.drift && drift.changes.is_empty(),
        "an agent reads drift against the latest applied snapshot: none for the applied configuration",
    )?;
    probe.ensure(
        matches!(
            planner
                .propose_change(&agent, &reference, "git:0123abc")
                .await,
            Err(Error::NoChanges)
        ),
        "a proposal that changes nothing is not filed",
    )?;
    let outside = fx.config_dir.to_str().step(CHECK)?;
    probe.ensure(
        matches!(
            planner.plan_config(&agent, outside).await,
            Err(Error::PathNotAllowed)
        ),
        "a bundle outside the allowed configuration roots is not read",
    )?;
    let change = copy_config(&scratch, &fx.config_dir, "without-partner")?;
    let partner = Path::new(&change).join("partners/partner-b2b-acme.yaml");
    fs::remove_file(&partner).step("the reference configuration has a partner to remove")?;
    let plan = planner
        .plan_config(&agent, &change)
        .await
        .step("a change is planned")?;
    let drift = planner
        .detect_drift(&agent, &change)
        .await
        .step("drift is detected")?;
    probe.ensure(
        drift.drift && !plan.plan.is_empty() && plan.required_approvals == 2,
        "a plan names the change, its diff_sha256 and the approvals it needs: two for a high-risk one",
    )?;
    let mut read_only = true;
    for statement in [
        "INSERT INTO reconcile_snapshots \
             (snapshot_id, source_ref, config_sha256, status, summary, applied_by, applied_at) \
         VALUES (gen_random_uuid(), 'x', repeat('0', 64), 'applied', '{}', 'x', now())",
        "UPDATE reconcile_snapshots SET status = 'applied'",
        "DELETE FROM reconcile_snapshots",
    ] {
        let outcome = sqlx::query(statement).execute(&fx.app).await;
        read_only &= outcome.is_err_and(|err| {
            err.as_database_error()
                .and_then(sqlx::error::DatabaseError::code)
                .is_some_and(|code| code == INSUFFICIENT_PRIVILEGE)
        });
    }
    probe.ensure(
        read_only,
        "the role the planner runs as cannot write the applied state",
    )?;

    // Proposing, approving, executing.
    let proposed = planner
        .propose_change(&agent, &change, "git:0123abc")
        .await
        .step("an agent files a change for approval")?;
    let (request_id, diff) = (proposed.request_id, proposed.change.diff_sha256.clone());
    probe.ensure(
        proposed.status == "pending" && diff == plan.diff_sha256,
        "an agent files a change for approval; the request is bound to the plan's diff_sha256",
    )?;
    let applier = CountingApplier(
        AtomicUsize::new(0),
        fx.doubles.witness(Double::ChangeApplier),
    );
    let execute = async |who: &Principal| {
        gate.execute_approved_change(who, request_id, &change, &applier)
            .await
    };
    probe.ensure(
        matches!(
            gate.approve_request(&agent, request_id, &diff).await,
            Err(Error::Forbidden(_))
        ) && matches!(execute(&agent).await, Err(Error::Forbidden(_)))
            && matches!(execute(&executor).await, Err(Error::Refused(_)))
            && applier.0.load(Ordering::SeqCst) == 0,
        "an agent can neither approve nor execute, and nothing executes before it is approved",
    )?;
    let wrong = "0".repeat(64);
    let mismatched = gate.approve_request(&first, request_id, &wrong).await;
    let approvers: i32 = sqlx::query_scalar(
        "SELECT cardinality(approved_by_subs) FROM hitl_approval_requests WHERE request_id = $1",
    )
    .bind(request_id)
    .fetch_one(&fx.owner)
    .await
    .step("the approval request is read")?;
    probe.ensure(
        mismatched.is_err() && approvers == 0,
        "an approval that names another diff_sha256 is refused",
    )?;
    let receipt = gate
        .approve_request(&first, request_id, &diff)
        .await
        .step("an authorised person approves the change")?;
    probe.ensure(
        receipt.approved_by_subs == [first.sub]
            && matches!(
                gate.approve_request(&first, request_id, &diff).await,
                Err(Error::Refused(_))
            )
            && matches!(execute(&executor).await, Err(Error::Refused(_))),
        "one person's approval, even given twice, does not execute a high-risk change",
    )?;
    gate.approve_request(&second, request_id, &diff)
        .await
        .step("a second person approves the change")?;

    // The approved bytes, or nothing.
    let commerce = Path::new(&change).join("apps/miniapp-commerce.yaml");
    let original = fs::read(&commerce).step("the reference configuration has the commerce app")?;
    fs::write(&commerce, [original.as_slice(), b"\n"].concat()).step("a file is rewritten")?;
    let altered = execute(&executor).await;
    fs::write(&commerce, &original).step("a file is rewritten")?;
    probe.ensure(
        matches!(altered, Err(Error::DiffMismatch)) && applier.0.load(Ordering::SeqCst) == 0,
        "a bundle that changed by one byte after the approval is a diff mismatch and is not executed",
    )?;
    probe.ensure(
        matches!(execute(&first).await, Err(Error::Forbidden(_))),
        "an approver without the execute permission cannot execute",
    )?;
    let executed = execute(&executor)
        .await
        .step("the approved change is executed")?;
    let (status, applied_by): (String, String) =
        sqlx::query_as("SELECT status, applied_by FROM reconcile_snapshots WHERE snapshot_id = $1")
            .bind(executed.snapshot_id)
            .fetch_one(&fx.owner)
            .await
            .step("the applied snapshot is read")?;
    probe.ensure(
        executed.diff_sha256 == diff
            && applier.0.load(Ordering::SeqCst) == 1
            && status == "applied"
            && applied_by == format!("sub:{}", executor.sub)
            && executed.approved_by_subs.iter().collect::<BTreeSet<_>>()
                == BTreeSet::from([&first.sub, &second.sub]),
        "with two approvers the exact approved change is executed and recorded as applied",
    )?;
    let again = execute(&executor).await;
    let drift = planner
        .detect_drift(&agent, &change)
        .await
        .step("drift is detected")?;
    let reference_drift = planner
        .detect_drift(&agent, &reference)
        .await
        .step("drift is detected")?;
    probe.ensure(
        matches!(again, Err(Error::Refused(_))) && applier.0.load(Ordering::SeqCst) == 1,
        "an approval is consumed by its execution: it does not run twice",
    )?;
    probe.ensure(
        !drift.drift
            && drift.applied_snapshot_id == Some(executed.snapshot_id)
            && reference_drift.drift,
        "after the execution the applied state is the new configuration, and the old one drifts",
    )
}

#[expect(
    clippy::too_many_lines,
    reason = "one requirement, checked step by step"
)]
async fn break_glass(fx: &Fixture, probe: &mut Probe) -> Result<(), Failed> {
    const CHECK: &str = "the custodians are registered";
    const KEY: &str = "a custodian key is generated";
    // The custodians, their keys and the registry that lists them exist only here.
    fx.doubles.stand_in(Double::CustodianKeys, ());
    let mut keys = Vec::new();
    let mut entries = Vec::new();
    for id in ["alice", "bob", "carol", "mallory"] {
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).step(KEY)?;
        let key = CustodianKey::from_pkcs8(&Zeroizing::new(pkcs8.as_ref().to_vec())).step(KEY)?;
        if id != "mallory" {
            entries.push(json!({ "key_id": id, "public_key": key.public_key() }));
        }
        keys.push((id, key));
    }
    let file = json!({
        "version": 1,
        "realms": { ADMIN: { "threshold": 2, "custodians": entries } },
    });
    let registry = DeploymentRegistry::parse(file.to_string().as_bytes()).step(CHECK)?;
    let incident = IncidentRef::parse("INC-2026-0001").step(CHECK)?;

    // An administrator locked out in every way.
    let app = fx.client(ADMIN, &["openid"], &[]).await?;
    let sub = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO subjects \
             (sub, realm_id, status, home_region, declared_country, session_version) \
         VALUES ($1, $2, 'suspended', 'KR', 'KR', 7)",
    )
    .bind(sub)
    .bind(ADMIN)
    .execute(&fx.owner)
    .await
    .step("a locked administrator is created")?;
    sqlx::query(
        "INSERT INTO recovery_cooldowns \
             (cooldown_id, realm_id, sub, reason, approver_subs, locked_until) \
         VALUES ($1, $2, $3, 'account_recovery', '{}', now() + interval '24 hours')",
    )
    .bind(Uuid::now_v7())
    .bind(ADMIN)
    .bind(sub)
    .execute(&fx.owner)
    .await
    .step("a locked administrator is created")?;
    for _ in 0..2 {
        let family = Uuid::now_v7();
        sqlx::query(
            "INSERT INTO refresh_token_families \
                 (family_id, realm_id, sub, client_id, current_token_hash, expires_at) \
             VALUES ($1, $2, $3, $4, $5, now() + interval '30 days')",
        )
        .bind(family)
        .bind(ADMIN)
        .bind(sub)
        .bind(&app.id)
        .bind(family.as_bytes().as_slice())
        .execute(&fx.owner)
        .await
        .step("a locked administrator is created")?;
    }
    let state = async || -> Result<(String, i64, i64, i64), Failed> {
        sqlx::query_as(
            "SELECT s.status, s.session_version, \
                    (SELECT count(*) FROM refresh_token_families f \
                      WHERE f.sub = s.sub AND NOT f.revoked), \
                    (SELECT count(*) FROM recovery_cooldowns c \
                      WHERE c.sub = s.sub AND c.locked_until > clock_timestamp()) \
             FROM subjects s WHERE s.sub = $1",
        )
        .bind(sub)
        .fetch_one(&fx.owner)
        .await
        .step("the administrator's state is read")
    };
    let locked = ("suspended".to_owned(), 7, 2, 1);

    let challenge = Challenge::new(
        ADMIN,
        sub,
        incident.clone(),
        OffsetDateTime::now_utc(),
        Duration::minutes(10),
    )
    .step("a challenge is issued")?;
    let sign = |ids: &[&str]| -> Result<Vec<CustodianSignature>, Failed> {
        ids.iter()
            .map(|id| {
                let (_, key) = keys.iter().find(|(key_id, _)| key_id == id).step(KEY)?;
                key.sign(id, &challenge, challenge.issued_at)
                    .step("a custodian signs")
            })
            .collect()
    };
    let run = async |signatures: Vec<CustodianSignature>| {
        invoke(&fx.ledger, &registry, &challenge, &signatures, &incident).await
    };

    let alone = run(sign(&["alice"])?).await;
    let twice = run(sign(&["alice", "alice"])?).await;
    probe.ensure(
        alone.is_err() && twice.is_err() && state().await? == locked,
        "one custodian, even signing twice, recovers nothing",
    )?;
    // Mallory signs under her own id, and under a registered one.
    let unregistered = run(sign(&["alice", "mallory"])?).await;
    let (_, mallory) = keys.iter().find(|(id, _)| *id == "mallory").step(KEY)?;
    let mut forged = sign(&["alice"])?;
    forged.push(
        mallory
            .sign("bob", &challenge, challenge.issued_at)
            .step("a custodian signs")?,
    );
    let forged = run(forged).await;
    probe.ensure(
        unregistered.is_err() && forged.is_err() && state().await? == locked,
        "a signature by a key the deployment did not register does not count",
    )?;
    let other_incident = IncidentRef::parse("INC-2026-0002").step(CHECK)?;
    let signatures = sign(&["carol", "alice"])?;
    let mismatched = invoke(
        &fx.ledger,
        &registry,
        &challenge,
        &signatures,
        &other_incident,
    )
    .await;
    probe.ensure(
        mismatched.is_err() && state().await? == locked,
        "signatures over one incident do not authorise another",
    )?;

    let receipt = run(signatures)
        .await
        .step("two of three custodians recover the administrator")?;
    probe.ensure(
        receipt.signer_key_ids == BTreeSet::from(["alice".to_owned(), "carol".to_owned()])
            && receipt.subject_sub == sub
            && state().await? == ("active".to_owned(), 8, 0, 0),
        "two of three custodians reactivate the administrator, end its sessions and lift its cooldowns",
    )?;
    let audited: Vec<(String, Option<String>, Value)> = sqlx::query_as(
        "SELECT outcome, actor_sub, metadata FROM audit_events \
         WHERE event_type = 'break_glass.invoked' AND subject_sub = $1",
    )
    .bind(sub)
    .fetch_all(&fx.owner)
    .await
    .step("the audit trail is read")?;
    let allowed: Vec<_> = audited.iter().filter(|event| event.0 == "allow").collect();
    probe.ensure(
        allowed.len() == 1
            && allowed[0].1.as_deref() == Some("break_glass:alice+carol")
            && allowed[0].2["incident_ref"] == "INC-2026-0001"
            && keys
                .iter()
                .all(|(_, key)| !allowed[0].2.to_string().contains(&key.public_key())),
        "the recovery is audited with its incident and signers, and without key material",
    )?;
    let replay = run(sign(&["bob", "carol"])?).await;
    probe.ensure(
        replay.is_err() && state().await? == ("active".to_owned(), 8, 0, 0),
        "a challenge is used once, whoever signs it again",
    )
}

pub(super) async fn req_12(fx: &Fixture, probe: &mut Probe) -> Result<(), Failed> {
    control_plane(fx, probe).await?;
    break_glass(fx, probe).await
}
