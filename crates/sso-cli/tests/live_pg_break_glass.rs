//! SEC-24 against a live PostgreSQL 16: a custodian quorum of the deployment's registry, and
//! nothing else, recovers a locked-out administrator, once, in one transaction together with
//! its `break_glass.invoked` audit event.
//!
//! `DATABASE_URL` must name a role that owns the schema and may create roles (a superuser in
//! CI). The procedure itself connects as a non-superuser break-glass role: a member of
//! `rustsso_realm_admin` with INSERT alone on the private consumption ledger.
//!
//! Without `DATABASE_URL` at build time these tests are reported as ignored. In CI that is a
//! failure: see `live_tests_are_not_skipped_in_ci`.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::str::FromStr;

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::Ed25519KeyPair;
use serde_json::{Value, json};
use sqlx::PgPool;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use sso_cli::break_glass::{
    BreakGlassError, Challenge, CustodianKey, CustodianRegistry, CustodianSignature,
    DEPLOYMENT_REGISTRY_PATH, DeploymentRegistry, IncidentRef, invoke,
};
use sso_storage::{DbRole, provision_login_role, run_migrations};
use time::{Duration, OffsetDateTime};
use tokio::sync::OnceCell;
use uuid::Uuid;
use zeroize::Zeroizing;

// Realm of this test binary, so that it never changes the rows other crates' tests rely on.
const ADMIN: &str = "cli-admin";
const CLIENT: &str = "cli-admin-console";
const BREAK_GLASS_ROLE: &str = "rustsso_cli_test_break_glass";
const INSUFFICIENT_PRIVILEGE: &str = "42501";
const INCIDENT: &str = "INC-2026-0001";
const TTL: Duration = Duration::minutes(10);

struct Passwords {
    app: String,
    realm_admin: String,
    break_glass: String,
}

static BOOTSTRAP: OnceCell<Passwords> = OnceCell::const_new();

fn database_url() -> String {
    std::env::var("DATABASE_URL").expect("DATABASE_URL must point at a PostgreSQL 16 database")
}

async fn owner_pool() -> PgPool {
    PgPoolOptions::new()
        .max_connections(2)
        .connect(&database_url())
        .await
        .expect("connect as the DATABASE_URL role")
}

async fn bootstrap() -> &'static Passwords {
    BOOTSTRAP
        .get_or_init(|| async {
            let owner = owner_pool().await;
            run_migrations(&owner).await.expect("apply migrations");
            sqlx::query(
                "INSERT INTO realms (realm_id, kind, mfa_policy, session_idle_sec) \
                 VALUES ('cli-admin', 'workforce_admin', 'required_passkey', 900) \
                 ON CONFLICT (realm_id) DO NOTHING",
            )
            .execute(&owner)
            .await
            .expect("seed realm");
            sqlx::query(
                "INSERT INTO clients (client_id, realm_id, tier, audience, redirect_uris, \
                     allowed_scopes, auth_methods, config_sha256) \
                 VALUES ($1, $2, 'first_party', 'https://cli-admin.test', '{}', '{openid}', \
                     '{passkey}', repeat('0', 64)) \
                 ON CONFLICT (client_id) DO NOTHING",
            )
            .bind(CLIENT)
            .bind(ADMIN)
            .execute(&owner)
            .await
            .expect("seed client");
            let password = || Uuid::new_v4().simple().to_string();
            let passwords = Passwords {
                app: password(),
                realm_admin: password(),
                break_glass: password(),
            };
            provision_login_role(&owner, DbRole::App, &passwords.app)
                .await
                .unwrap();
            provision_login_role(&owner, DbRole::RealmAdmin, &passwords.realm_admin)
                .await
                .unwrap();
            // The break-glass role of a deployment: what rustsso_realm_admin may do, plus
            // recording a used challenge. Not a superuser, so RLS applies.
            for statement in [
                format!(
                    "DO $$ BEGIN \
                       IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = '{BREAK_GLASS_ROLE}') THEN \
                         CREATE ROLE {BREAK_GLASS_ROLE} LOGIN IN ROLE rustsso_realm_admin; \
                       END IF; \
                     END $$"
                ),
                format!("GRANT INSERT ON break_glass_consumed TO {BREAK_GLASS_ROLE}"),
                format!(
                    "ALTER ROLE {BREAK_GLASS_ROLE} PASSWORD '{}'",
                    passwords.break_glass
                ),
            ] {
                sqlx::query(sqlx::AssertSqlSafe(statement))
                    .execute(&owner)
                    .await
                    .expect("provision the break-glass role");
            }
            owner.close().await;
            passwords
        })
        .await
}

fn role_options(role: &str, password: &str) -> PgConnectOptions {
    PgConnectOptions::from_str(&database_url())
        .expect("parse DATABASE_URL")
        .username(role)
        .password(password)
}

async fn role_pool(role: &str, password: &str) -> PgPool {
    PgPoolOptions::new()
        .max_connections(4)
        .connect_with(role_options(role, password))
        .await
        .unwrap_or_else(|err| panic!("connect as {role}: {err}"))
}

/// Three custodians and the registry that names them for `realm`.
struct Custodians {
    keys: Vec<(&'static str, CustodianKey, Zeroizing<Vec<u8>>)>,
    registry: DeploymentRegistry,
}

fn custodians(realm: &str) -> Custodians {
    named_custodians(realm, ["alice", "bob", "carol"])
}

fn named_custodians(realm: &str, ids: [&'static str; 3]) -> Custodians {
    let mut keys = Vec::new();
    let mut entries = Vec::new();
    for id in ids {
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
        let bytes = Zeroizing::new(pkcs8.as_ref().to_vec());
        let key = CustodianKey::from_pkcs8(&bytes).unwrap();
        entries.push(json!({ "key_id": id, "public_key": key.public_key() }));
        keys.push((id, key, bytes));
    }
    let file = json!({
        "version": 1,
        "realms": { realm: { "threshold": 2, "custodians": entries } },
    });
    Custodians {
        registry: DeploymentRegistry::parse(file.to_string().as_bytes()).unwrap(),
        keys,
    }
}

impl Custodians {
    fn sign(&self, ids: &[&str], challenge: &Challenge) -> Vec<CustodianSignature> {
        ids.iter()
            .map(|id| {
                let (_, key, _) = self.keys.iter().find(|(key_id, ..)| key_id == id).unwrap();
                key.sign(id, challenge, challenge.issued_at).unwrap()
            })
            .collect()
    }
}

struct Harness {
    owner: PgPool,
    app: PgPool,
    realm_admin: PgPool,
    /// The role the procedure runs as.
    break_glass: PgPool,
    /// The custodians the deployment registered for the realm.
    custodians: Custodians,
}

async fn harness() -> Harness {
    let passwords = bootstrap().await;
    let realm_admin = role_pool(DbRole::RealmAdmin.name(), &passwords.realm_admin).await;
    let break_glass = role_pool(BREAK_GLASS_ROLE, &passwords.break_glass).await;
    let bypasses_rls: bool = sqlx::query_scalar(
        "SELECT rolsuper OR rolbypassrls FROM pg_roles WHERE rolname = current_user",
    )
    .fetch_one(&break_glass)
    .await
    .unwrap();
    assert!(
        !bypasses_rls,
        "the procedure must not run as a role that bypasses RLS"
    );
    Harness {
        owner: owner_pool().await,
        app: role_pool(DbRole::App.name(), &passwords.app).await,
        realm_admin,
        break_glass,
        custodians: custodians(ADMIN),
    }
}

/// What a break-glass is there to change, as the schema owner sees it.
#[derive(Debug, Clone, PartialEq, Eq)]
struct SubjectState {
    status: String,
    session_version: i64,
    live_refresh_families: i64,
    revoked_by_break_glass: i64,
    /// Cooldowns still in force, by the query `sso-webauthn` refuses a recovery with.
    active_cooldowns: i64,
    cooldown_rows: i64,
}

fn incident() -> IncidentRef {
    IncidentRef::parse(INCIDENT).unwrap()
}

impl Harness {
    /// An administrator who is locked out in every way: suspended, in two recovery
    /// cooldowns, with two refresh token families still alive from before.
    async fn seed_locked_admin(&self) -> Uuid {
        let sub = Uuid::now_v7();
        sqlx::query(
            "INSERT INTO subjects (sub, realm_id, status, home_region, declared_country, session_version) \
             VALUES ($1, $2, 'suspended', 'KR', 'KR', 7)",
        )
        .bind(sub)
        .bind(ADMIN)
        .execute(&self.owner)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO recovery_cooldowns (cooldown_id, realm_id, sub, reason, approver_subs, locked_until) \
             VALUES ($1, $3, $4, 'account_recovery', '{}', now() + interval '24 hours'), \
                    ($2, $3, $4, 'dual_control_admin_recovery', ARRAY[$5, $6]::uuid[], \
                     now() + interval '72 hours')",
        )
        .bind(Uuid::now_v7())
        .bind(Uuid::now_v7())
        .bind(ADMIN)
        .bind(sub)
        .bind(Uuid::now_v7())
        .bind(Uuid::now_v7())
        .execute(&self.owner)
        .await
        .unwrap();
        for _ in 0..2 {
            self.seed_refresh_family(sub).await;
        }
        sub
    }

    async fn seed_refresh_family(&self, sub: Uuid) -> Uuid {
        let family = Uuid::now_v7();
        sqlx::query(
            "INSERT INTO refresh_token_families \
                 (family_id, realm_id, sub, client_id, current_token_hash, expires_at) \
             VALUES ($1, $2, $3, $4, $5, now() + interval '30 days')",
        )
        .bind(family)
        .bind(ADMIN)
        .bind(sub)
        .bind(CLIENT)
        .bind(family.as_bytes().as_slice())
        .execute(&self.owner)
        .await
        .unwrap();
        family
    }

    async fn state(&self, sub: Uuid) -> SubjectState {
        let (status, session_version): (String, i64) =
            sqlx::query_as("SELECT status, session_version FROM subjects WHERE sub = $1")
                .bind(sub)
                .fetch_one(&self.owner)
                .await
                .unwrap();
        let (live_refresh_families, revoked_by_break_glass): (i64, i64) = sqlx::query_as(
            "SELECT count(*) FILTER (WHERE NOT revoked), \
                    count(*) FILTER (WHERE revoked AND revoke_reason = 'break_glass') \
             FROM refresh_token_families WHERE sub = $1",
        )
        .bind(sub)
        .fetch_one(&self.owner)
        .await
        .unwrap();
        let (active_cooldowns, cooldown_rows): (i64, i64) = sqlx::query_as(
            "SELECT count(*) FILTER (WHERE locked_until > clock_timestamp()), count(*) \
             FROM recovery_cooldowns WHERE sub = $1",
        )
        .bind(sub)
        .fetch_one(&self.owner)
        .await
        .unwrap();
        SubjectState {
            status,
            session_version,
            live_refresh_families,
            revoked_by_break_glass,
            active_cooldowns,
            cooldown_rows,
        }
    }

    async fn consumed(&self, challenge: &Challenge) -> bool {
        sqlx::query_scalar(
            "SELECT EXISTS (SELECT FROM break_glass_consumed WHERE challenge_id = $1)",
        )
        .bind(challenge.challenge_id)
        .fetch_one(&self.owner)
        .await
        .unwrap()
    }

    fn challenge(subject: Uuid) -> Challenge {
        Challenge::new(ADMIN, subject, incident(), OffsetDateTime::now_utc(), TTL).unwrap()
    }

    async fn invoke(
        &self,
        challenge: &Challenge,
        signatures: &[CustodianSignature],
    ) -> Result<sso_cli::break_glass::Receipt, BreakGlassError> {
        let registry = &self.custodians.registry;
        invoke(
            &self.break_glass,
            registry,
            challenge,
            signatures,
            &incident(),
        )
        .await
    }

    /// `outcome, actor_sub, auth_method, subject_sub, metadata` of this challenge's events.
    async fn audited(&self, event_type: &str, challenge: &Challenge) -> Vec<AuditRow> {
        sqlx::query_as(
            "SELECT outcome, actor_sub, auth_method, subject_sub, metadata FROM audit_events \
             WHERE realm_id = $1 AND event_type = $2 AND metadata->>'challenge_id' = $3 \
             ORDER BY event_id",
        )
        .bind(ADMIN)
        .bind(event_type)
        .bind(challenge.challenge_id.to_string())
        .fetch_all(&self.owner)
        .await
        .unwrap()
    }
}

type AuditRow = (String, Option<String>, String, Option<Uuid>, Value);

const LOCKED: SubjectState = SubjectState {
    status: String::new(),
    session_version: 7,
    live_refresh_families: 2,
    revoked_by_break_glass: 0,
    active_cooldowns: 2,
    cooldown_rows: 2,
};

fn locked() -> SubjectState {
    SubjectState {
        status: "suspended".into(),
        ..LOCKED
    }
}

fn recovered() -> SubjectState {
    SubjectState {
        status: "active".into(),
        session_version: 8,
        live_refresh_families: 0,
        revoked_by_break_glass: 2,
        active_cooldowns: 0,
        cooldown_rows: 2,
    }
}

#[test]
fn live_tests_are_not_skipped_in_ci() {
    if std::env::var_os("CI").is_some() {
        assert!(
            cfg!(live_pg) && std::env::var_os("DATABASE_URL").is_some(),
            "CI must run the live PostgreSQL tests: DATABASE_URL was not set at build and run time"
        );
    }
}

// SEC-24: two different offline keys of three, with the identity provider out of the
// picture, really recover the account: active again, cooldowns over, every earlier session
// and refresh token dead, all of it on the immutable record, and only once.
#[tokio::test]
#[cfg_attr(not(live_pg), ignore = "DATABASE_URL is not set")]
async fn two_of_three_custodians_recover_a_locked_admin_in_one_transaction() {
    let h = harness().await;
    let subject = h.seed_locked_admin().await;
    let bystander = h.seed_locked_admin().await;
    assert_eq!(h.state(subject).await, locked());
    let challenge = Harness::challenge(subject);
    let signatures = h.custodians.sign(&["carol", "alice"], &challenge);

    let receipt = h.invoke(&challenge, &signatures).await.unwrap();
    let signers = BTreeSet::from(["alice".to_owned(), "carol".to_owned()]);
    assert_eq!(receipt.signer_key_ids, signers);
    assert_eq!(receipt.subject_sub, subject);
    assert_eq!(receipt.incident_ref, incident());
    assert_eq!(receipt.previous_status, "suspended");
    assert_eq!(receipt.session_version, 8);
    assert_eq!(receipt.revoked_refresh_families, 2);
    assert_eq!(receipt.lifted_cooldowns, 2);

    // What the receipt says is what the database holds, and nobody else was touched.
    assert_eq!(h.state(subject).await, recovered());
    assert_eq!(h.state(bystander).await, locked());

    let audit = h.audited("break_glass.invoked", &challenge).await;
    assert_eq!(audit.len(), 1);
    let (outcome, actor, auth_method, audited_subject, metadata) = &audit[0];
    assert_eq!(
        (outcome.as_str(), auth_method.as_str()),
        ("allow", "break_glass")
    );
    assert_eq!(actor.as_deref(), Some("break_glass:alice+carol"));
    assert_eq!(*audited_subject, Some(subject));
    assert_eq!(metadata["receipt_id"], receipt.receipt_id.to_string());
    assert_eq!(metadata["incident_ref"], INCIDENT);
    assert_eq!(metadata["action"], "admin_recovery");
    assert_eq!(metadata["signer_key_ids"], json!(["alice", "carol"]));
    assert_eq!(
        metadata["custodian_registry_sha256"],
        h.custodians.registry.sha256()
    );
    assert_eq!(metadata["previous_status"], "suspended");
    assert_eq!(metadata["session_version"], 8);
    assert_eq!(metadata["revoked_refresh_families"], 2);
    assert_eq!(metadata["lifted_cooldowns"], 2);
    // No signature, no key and no free text anywhere in the record or the receipt.
    let recorded = format!(
        "{metadata} {} {receipt:?}",
        serde_json::to_string(&receipt).unwrap()
    );
    assert!(!recorded.contains("reason"), "{recorded}");
    for signature in &signatures {
        assert!(!recorded.contains(&signature.signature), "{recorded}");
    }
    for (_, key, _) in &h.custodians.keys {
        assert!(!recorded.contains(&key.public_key()), "{recorded}");
    }
    let event_id: i64 =
        sqlx::query_scalar("SELECT event_id FROM audit_events WHERE metadata->>'receipt_id' = $1")
            .bind(receipt.receipt_id.to_string())
            .fetch_one(&h.owner)
            .await
            .unwrap();
    assert_eq!(event_id, receipt.audit_event_id);

    // WORM: not even the schema owner rewrites or removes the record.
    for statement in [
        "UPDATE audit_events SET outcome = 'deny' WHERE event_id = $1",
        "DELETE FROM audit_events WHERE event_id = $1",
    ] {
        let err = sqlx::query(statement)
            .bind(event_id)
            .execute(&h.owner)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("append-only"), "{err}");
    }

    // One challenge, one recovery. The account is suspended again and gets a new session;
    // the same signatures, twice more, change nothing.
    sqlx::query("UPDATE subjects SET status = 'suspended' WHERE sub = $1")
        .bind(subject)
        .execute(&h.owner)
        .await
        .unwrap();
    h.seed_refresh_family(subject).await;
    let before = h.state(subject).await;
    for _ in 0..2 {
        let again = h.invoke(&challenge, &signatures).await;
        assert!(
            matches!(again, Err(BreakGlassError::AlreadyUsed)),
            "{again:?}"
        );
    }
    let other_quorum = h.custodians.sign(&["bob", "carol"], &challenge);
    let again = h.invoke(&challenge, &other_quorum).await;
    assert!(
        matches!(again, Err(BreakGlassError::AlreadyUsed)),
        "{again:?}"
    );
    assert_eq!(h.state(subject).await, before);
    assert_eq!(before.status, "suspended");
    assert_eq!(before.live_refresh_families, 1);
    assert_eq!(h.audited("break_glass.invoked", &challenge).await.len(), 1);
    assert_eq!(h.audited("break_glass.denied", &challenge).await.len(), 3);
}

#[tokio::test]
#[cfg_attr(not(live_pg), ignore = "DATABASE_URL is not set")]
async fn recovery_and_replay_leave_no_app_readable_break_glass_details() {
    let mut h = harness().await;
    h.custodians = named_custodians(ADMIN, ["offline-a", "offline-b", "offline-c"]);
    let subject = h.seed_locked_admin().await;
    let challenge = Harness::challenge(subject);
    let signatures = h.custodians.sign(&["offline-a", "offline-b"], &challenge);
    let receipt = h.invoke(&challenge, &signatures).await.unwrap();
    assert!(matches!(
        h.invoke(&challenge, &signatures).await,
        Err(BreakGlassError::AlreadyUsed)
    ));
    assert!(h.consumed(&challenge).await);
    assert_eq!(h.audited("break_glass.invoked", &challenge).await.len(), 1);
    assert_eq!(h.audited("break_glass.denied", &challenge).await.len(), 1);
    let mirrored: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT FROM reconcile_snapshots WHERE snapshot_id = $1)",
    )
    .bind(challenge.challenge_id)
    .fetch_one(&h.owner)
    .await
    .unwrap();
    assert!(!mirrored);

    // Use the real realm context. An unscoped connection sees no audit rows even
    // without the extra policies. Ordinary account access must still work.
    let mut tx = sso_storage::begin_realm_tx(&h.app, ADMIN).await.unwrap();
    let visible: Uuid = sqlx::query_scalar("SELECT sub FROM subjects WHERE sub = $1")
        .bind(subject)
        .fetch_one(&mut *tx)
        .await
        .unwrap();
    assert_eq!(visible, subject);

    // PostgreSQL quotes every identifier and literal. Only existing account and
    // cooldown rows already referenced this subject before recovery.
    let tables: String = sqlx::query_scalar(
        "SELECT string_agg(format('SELECT %L AS source, to_jsonb(t) AS data FROM public.%I t', \
                                   relname, relname), ' UNION ALL ') \
         FROM pg_class WHERE relnamespace = 'public'::regnamespace \
         AND relkind IN ('r','p','v','m') AND has_table_privilege(oid, 'SELECT')",
    )
    .fetch_one(&mut *tx)
    .await
    .unwrap();
    let leaks: Vec<String> = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "SELECT DISTINCT source FROM ({tables}) AS app_rows \
         WHERE (CASE WHEN source IN ('subjects', 'recovery_cooldowns') \
                     THEN data - 'sub' ELSE data END)::text LIKE ANY($1)"
    )))
    .bind(vec![
        format!("%{subject}%"),
        format!("%{}%", challenge.challenge_id),
        format!("%{}%", receipt.receipt_id),
        format!("%{INCIDENT}%"),
        "%offline-a%".to_owned(),
        "%offline-b%".to_owned(),
    ])
    .fetch_all(&mut *tx)
    .await
    .unwrap();
    assert!(leaks.is_empty(), "app can read recovery data in {leaks:?}");
}

// SEC-24: one key, one key twice, an expired challenge, another incident, keys the
// deployment did not register: nothing is recovered and the attempt is on record.
#[tokio::test]
#[cfg_attr(not(live_pg), ignore = "DATABASE_URL is not set")]
#[expect(clippy::too_many_lines, reason = "one setup, many refusals")]
async fn without_a_registered_quorum_nothing_changes() {
    let h = harness().await;
    let subject = h.seed_locked_admin().await;
    let challenge = Harness::challenge(subject);
    let alice = h.custodians.sign(&["alice"], &challenge);
    let quorum = h.custodians.sign(&["alice", "bob"], &challenge);

    let one = h.invoke(&challenge, &alice).await;
    assert!(
        matches!(
            one,
            Err(BreakGlassError::InsufficientSignatures {
                got: 1,
                required: 2
            })
        ),
        "{one:?}"
    );
    let twice = [alice[0].clone(), alice[0].clone()];
    let duplicate = h.invoke(&challenge, &twice).await;
    assert!(
        matches!(duplicate, Err(BreakGlassError::DuplicateCustodian)),
        "{duplicate:?}"
    );

    // A complete quorum of keys somebody generated for the occasion, under new names and
    // under the registered ones. Their own registry would accept them; the deployment's
    // does not, and it is the only one asked.
    let outsiders = custodians(ADMIN);
    let self_signed = outsiders.sign(&["alice", "bob", "carol"], &challenge);
    let injected = h.invoke(&challenge, &self_signed).await;
    assert!(
        matches!(injected, Err(BreakGlassError::InvalidSignature)),
        "{injected:?}"
    );
    let mut renamed = self_signed.clone();
    for (signature, id) in renamed
        .iter_mut()
        .zip(["mallory-1", "mallory-2", "mallory-3"])
    {
        id.clone_into(&mut signature.key_id);
    }
    let unknown = h.invoke(&challenge, &renamed).await;
    assert!(
        matches!(unknown, Err(BreakGlassError::UnknownCustodian)),
        "{unknown:?}"
    );
    // One registered signature topped up with an unregistered one.
    let mixed = [alice[0].clone(), renamed[0].clone()];
    let topped_up = h.invoke(&challenge, &mixed).await;
    assert!(
        matches!(topped_up, Err(BreakGlassError::UnknownCustodian)),
        "{topped_up:?}"
    );
    // A registry that has custodians for other realms only: no database row is touched.
    let elsewhere = custodians("some-other-realm");
    let foreign = elsewhere.sign(&["alice", "bob"], &challenge);
    let unregistered = invoke(
        &h.break_glass,
        &elsewhere.registry,
        &challenge,
        &foreign,
        &incident(),
    )
    .await;
    assert!(
        matches!(unregistered, Err(BreakGlassError::RealmNotRegistered)),
        "{unregistered:?}"
    );
    assert!(matches!(
        elsewhere.registry.custodians(ADMIN),
        Err(BreakGlassError::RealmNotRegistered)
    ));

    // The incident named at invocation is not the one that was signed.
    let other = IncidentRef::parse("INC-2026-9999").unwrap();
    let registry = &h.custodians.registry;
    let mismatch = invoke(&h.break_glass, registry, &challenge, &quorum, &other).await;
    assert!(
        matches!(mismatch, Err(BreakGlassError::IncidentRefMismatch)),
        "{mismatch:?}"
    );

    // Signed by a quorum while it was valid, presented after it expired. The database clock
    // decides, whatever the clock of the machine running the CLI says.
    let an_hour_ago = OffsetDateTime::now_utc() - Duration::hours(1);
    let expired = Challenge::new(ADMIN, subject, incident(), an_hour_ago, TTL).unwrap();
    let signatures = h.custodians.sign(&["alice", "bob"], &expired);
    let late = h.invoke(&expired, &signatures).await;
    assert!(matches!(late, Err(BreakGlassError::Expired)), "{late:?}");

    // A quorum for a subject that does not exist in the realm, and for a deleted one.
    let nobody = Harness::challenge(Uuid::now_v7());
    let deleted = h.seed_locked_admin().await;
    sqlx::query("UPDATE subjects SET status = 'deleted', deleted_at = now() WHERE sub = $1")
        .bind(deleted)
        .execute(&h.owner)
        .await
        .unwrap();
    let gone = Harness::challenge(deleted);
    for missing in [&nobody, &gone] {
        let signatures = h.custodians.sign(&["alice", "bob"], missing);
        let result = h.invoke(missing, &signatures).await;
        assert!(
            matches!(result, Err(BreakGlassError::SubjectNotFound)),
            "{result:?}"
        );
    }
    assert_eq!(h.state(deleted).await.status, "deleted");

    assert_eq!(h.state(subject).await, locked());
    for refused in [&challenge, &expired, &nobody, &gone] {
        assert_eq!(h.audited("break_glass.invoked", refused).await.len(), 0);
    }
    let denied = h.audited("break_glass.denied", &challenge).await;
    assert_eq!(denied.len(), 5, "{denied:?}");
    assert!(denied.iter().all(|(outcome, actor, ..)| {
        outcome == "deny" && actor.as_deref() == Some("break_glass")
    }));
    assert_eq!(h.audited("break_glass.denied", &expired).await.len(), 1);

    // After all of that, the untouched challenge still works for the real quorum.
    h.invoke(&challenge, &quorum).await.unwrap();
    assert_eq!(h.state(subject).await, recovered());
}

// SEC-24: `rustsso_app` can write any audit row and any approval row it likes. None of them
// is read, neither as authority nor as "this challenge was used": a row planted under the
// challenge's id does not stop the real quorum, and the ledger that does decide is one the
// request-handling roles cannot write.
#[tokio::test]
#[cfg_attr(not(live_pg), ignore = "DATABASE_URL is not set")]
async fn rows_the_application_role_plants_neither_authorise_nor_block() {
    let h = harness().await;
    let subject = h.seed_locked_admin().await;
    let challenge = Harness::challenge(subject);
    let alice = h.custodians.sign(&["alice"], &challenge);

    // Before anybody invoked anything, the application role records that this very
    // challenge was invoked and allowed, exactly as the procedure itself would, and files
    // an approved request under the challenge's id for good measure.
    let mut tx = sso_storage::begin_realm_tx(&h.app, ADMIN).await.unwrap();
    for event_type in ["break_glass.invoked", "break_glass.approved"] {
        sqlx::query(
            "INSERT INTO audit_events \
                 (realm_id, subject_sub, actor_sub, auth_method, event_type, outcome, metadata) \
             VALUES ($1, $2, 'break_glass:alice+bob', 'break_glass', $3, 'allow', $4)",
        )
        .bind(ADMIN)
        .bind(subject)
        .bind(event_type)
        .bind(json!({
            "challenge_id": challenge.challenge_id,
            "receipt_id": Uuid::now_v7(),
            "signer_key_ids": ["alice", "bob"],
        }))
        .execute(&mut *tx)
        .await
        .unwrap();
    }
    sqlx::query(
        "INSERT INTO hitl_approval_requests \
             (request_id, realm_id, action_kind, requested_by, target_summary, diff_sha256, \
              status, approved_by_subs, expires_at) \
         VALUES ($1, $2, 'admin_recovery', 'break_glass:alice+bob', $3, repeat('0', 64), \
                 'approved', ARRAY[$4, $5]::uuid[], now() + interval '1 hour')",
    )
    .bind(challenge.challenge_id)
    .bind(ADMIN)
    .bind(json!({ "challenge_id": challenge.challenge_id, "subject_sub": subject }))
    .bind(Uuid::now_v7())
    .bind(Uuid::now_v7())
    .execute(&mut *tx)
    .await
    .unwrap();
    tx.commit().await.unwrap();
    assert_eq!(h.audited("break_glass.invoked", &challenge).await.len(), 1);

    // The ledger itself is out of reach of both request-handling roles, in every way.
    let ledger_queries = [
        "SELECT * FROM break_glass_consumed WHERE challenge_id = $1",
        "INSERT INTO break_glass_consumed (challenge_id) VALUES ($1)",
        "UPDATE break_glass_consumed SET challenge_id = $1",
        "DELETE FROM break_glass_consumed WHERE challenge_id = $1",
    ];
    for pool in [&h.app, &h.realm_admin] {
        for statement in ledger_queries {
            let err = sqlx::query(statement)
                .bind(challenge.challenge_id)
                .execute(pool)
                .await
                .unwrap_err();
            let code = err
                .as_database_error()
                .and_then(|err| err.code().map(std::borrow::Cow::into_owned));
            assert_eq!(code.as_deref(), Some(INSUFFICIENT_PRIVILEGE), "{statement}");
        }
    }

    // The planted rows authorise nothing: one signature is still one signature.
    for signatures in [&alice[..], &[]] {
        let result = h.invoke(&challenge, signatures).await;
        assert!(
            matches!(result, Err(BreakGlassError::InsufficientSignatures { .. })),
            "{result:?}"
        );
    }
    assert_eq!(h.state(subject).await, locked());

    // And they block nothing: the real 2-of-3 quorum recovers the account.
    let quorum = h.custodians.sign(&["alice", "bob"], &challenge);
    let receipt = h.invoke(&challenge, &quorum).await.unwrap();
    assert_eq!(h.state(subject).await, recovered());
    let invoked = h.audited("break_glass.invoked", &challenge).await;
    assert_eq!(invoked.len(), 2, "the forged event and the real one");
    assert_eq!(invoked[1].4["receipt_id"], receipt.receipt_id.to_string());

    // Used once, it is used: the second and third run are refused and change nothing, also
    // after the application role removed what it is able to remove.
    let mut tx = sso_storage::begin_realm_tx(&h.app, ADMIN).await.unwrap();
    sqlx::query("DELETE FROM hitl_approval_requests WHERE request_id = $1")
        .bind(challenge.challenge_id)
        .execute(&mut *tx)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    sqlx::query("UPDATE subjects SET status = 'suspended' WHERE sub = $1")
        .bind(subject)
        .execute(&h.owner)
        .await
        .unwrap();
    for signatures in [&quorum, &h.custodians.sign(&["bob", "carol"], &challenge)] {
        let replay = h.invoke(&challenge, signatures).await;
        assert!(
            matches!(replay, Err(BreakGlassError::AlreadyUsed)),
            "{replay:?}"
        );
    }
    let after = h.state(subject).await;
    assert_eq!(
        (after.status.as_str(), after.session_version),
        ("suspended", 8)
    );
    assert!(h.consumed(&challenge).await);
    assert_eq!(h.audited("break_glass.invoked", &challenge).await.len(), 2);
}

// SEC-24: the custodians sign "valid until". A challenge that expires while the recovery
// waits for the subject's row is expired when the row is finally locked, and is refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[cfg_attr(not(live_pg), ignore = "DATABASE_URL is not set")]
async fn a_challenge_that_expires_while_waiting_for_the_lock_is_refused() {
    let h = harness().await;
    let subject = h.seed_locked_admin().await;
    // Whole seconds: valid for at least three more seconds, at most four.
    let now = OffsetDateTime::now_utc();
    let challenge = Challenge::new(ADMIN, subject, incident(), now, Duration::seconds(4)).unwrap();
    let signatures = h.custodians.sign(&["alice", "bob"], &challenge);

    // Somebody else holds the subject's row.
    let mut blocker = h.owner.begin().await.unwrap();
    sqlx::query("SELECT 1 FROM subjects WHERE sub = $1 FOR UPDATE")
        .bind(subject)
        .execute(&mut *blocker)
        .await
        .unwrap();

    let pool = h.break_glass.clone();
    let registry = h.custodians.registry.clone();
    let (waiting_challenge, waiting_signatures) = (challenge.clone(), signatures.clone());
    let waiting = tokio::spawn(async move {
        invoke(
            &pool,
            &registry,
            &waiting_challenge,
            &waiting_signatures,
            &incident(),
        )
        .await
    });

    // The invocation passed its first expiry check (the challenge is still valid by the
    // database clock) and is now waiting for the row.
    let mut waits = false;
    for _ in 0..40 {
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        waits = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM pg_stat_activity \
             WHERE usename = $1 AND wait_event_type = 'Lock' AND query LIKE '%FROM subjects%')",
        )
        .bind(BREAK_GLASS_ROLE)
        .fetch_one(&h.owner)
        .await
        .unwrap();
        if waits {
            break;
        }
    }
    assert!(waits, "the invocation never waited for the subject row");
    let still_valid: bool = sqlx::query_scalar("SELECT clock_timestamp() < $1")
        .bind(challenge.expires_at)
        .fetch_one(&h.owner)
        .await
        .unwrap();
    assert!(
        still_valid,
        "the challenge expired before the lock wait began"
    );
    assert!(!waiting.is_finished());

    // The row is released only once the database clock is past the expiry.
    loop {
        let expired: bool =
            sqlx::query_scalar("SELECT clock_timestamp() > $1 + interval '200 milliseconds'")
                .bind(challenge.expires_at)
                .fetch_one(&h.owner)
                .await
                .unwrap();
        if expired {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    assert!(
        !waiting.is_finished(),
        "the lock wait timed out before the expiry"
    );
    blocker.rollback().await.unwrap();

    let late = waiting.await.unwrap();
    assert!(matches!(late, Err(BreakGlassError::Expired)), "{late:?}");
    assert!(!h.consumed(&challenge).await);
    assert_eq!(h.state(subject).await, locked());
    assert_eq!(h.audited("break_glass.invoked", &challenge).await.len(), 0);
    let denied = h.audited("break_glass.denied", &challenge).await;
    assert_eq!(denied.len(), 1);
    assert_eq!(denied[0].4["refusal"], "the challenge has expired");

    // The same quorum with a challenge that is still valid recovers the account.
    let fresh = Harness::challenge(subject);
    let signatures = h.custodians.sign(&["alice", "bob"], &fresh);
    h.invoke(&fresh, &signatures).await.unwrap();
    assert_eq!(h.state(subject).await, recovered());
}

// SEC-24: the recovery is one transaction. If any part of it cannot be done, none of it
// was: the account stays locked, the challenge stays unused, there is no receipt.
#[tokio::test]
#[cfg_attr(not(live_pg), ignore = "DATABASE_URL is not set")]
async fn a_recovery_that_cannot_complete_changes_nothing() {
    let h = harness().await;
    let subject = h.seed_locked_admin().await;
    let challenge = Harness::challenge(subject);
    let signatures = h.custodians.sign(&["alice", "bob"], &challenge);
    let registry = &h.custodians.registry;

    // The request-handling roles are not allowed to run it at all: one has no all-tenants
    // scope, neither can record a used challenge.
    let as_app = invoke(&h.app, registry, &challenge, &signatures, &incident()).await;
    assert!(
        matches!(as_app, Err(BreakGlassError::RealmAdminRoleRequired)),
        "{as_app:?}"
    );
    let as_admin = invoke(
        &h.realm_admin,
        registry,
        &challenge,
        &signatures,
        &incident(),
    )
    .await;
    assert!(
        matches!(as_admin, Err(BreakGlassError::LedgerRoleRequired)),
        "{as_admin:?}"
    );
    assert_eq!(h.state(subject).await, locked());

    // Somebody holds one of the subject's refresh token families. By the time the recovery
    // reaches it, it has verified the quorum, consumed the challenge and reactivated the
    // subject; it gives up on the lock and all of that is undone.
    let mut blocker = h.owner.begin().await.unwrap();
    sqlx::query("SELECT 1 FROM refresh_token_families WHERE sub = $1 FOR UPDATE")
        .bind(subject)
        .execute(&mut *blocker)
        .await
        .unwrap();
    let failed = h.invoke(&challenge, &signatures).await;
    match &failed {
        // 55P03: lock_not_available.
        Err(BreakGlassError::Database(class)) => assert!(class.contains("55P03"), "{class}"),
        other => panic!("expected the transaction to fail, got {other:?}"),
    }
    blocker.rollback().await.unwrap();
    assert_eq!(h.state(subject).await, locked());
    assert!(!h.consumed(&challenge).await);
    assert_eq!(h.audited("break_glass.invoked", &challenge).await.len(), 0);

    // The challenge was not consumed by the failed attempt.
    h.invoke(&challenge, &signatures).await.unwrap();
    assert_eq!(h.state(subject).await, recovered());
    assert_eq!(h.audited("break_glass.invoked", &challenge).await.len(), 1);
}

// SEC-24: several invocations of one challenge at the same time recover once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[cfg_attr(not(live_pg), ignore = "DATABASE_URL is not set")]
async fn concurrent_invocations_recover_once() {
    let h = harness().await;
    let subject = h.seed_locked_admin().await;
    let challenge = Harness::challenge(subject);
    let signatures = h.custodians.sign(&["bob", "carol"], &challenge);

    let run = || h.invoke(&challenge, &signatures);
    let (a, b, c) = tokio::join!(run(), run(), run());
    let granted = [&a, &b, &c].iter().filter(|result| result.is_ok()).count();
    assert_eq!(granted, 1, "{a:?} {b:?} {c:?}");
    assert_eq!(h.audited("break_glass.invoked", &challenge).await.len(), 1);
    assert_eq!(h.state(subject).await, recovered());
}

// SEC-24: the binary, with working break-glass database credentials and a quorum of keys
// the operator made and registered in a file of their own. There is no option to make it
// read that file, so the database is not touched.
#[tokio::test]
#[cfg_attr(not(live_pg), ignore = "DATABASE_URL is not set")]
async fn the_binary_accepts_no_custodians_but_the_deployments() {
    let h = harness().await;
    let subject = h.seed_locked_admin().await;
    let dir: PathBuf = std::env::temp_dir().join(format!("rustsso-bg-{}", Uuid::new_v4()));
    fs::create_dir_all(&dir).unwrap();
    let path = |name: &str| dir.join(name).to_str().unwrap().to_owned();
    for (id, _, pkcs8) in &h.custodians.keys {
        fs::write(path(&format!("{id}.pk8")), &**pkcs8).unwrap();
    }
    let password = &bootstrap().await.break_glass;
    let options = role_options(BREAK_GLASS_ROLE, password);
    let url = format!(
        "postgres://{BREAK_GLASS_ROLE}:{password}@{}:{}/{}",
        options.get_host(),
        options.get_port(),
        options.get_database().unwrap()
    );
    let rustsso = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_rustsso"))
            .args(args)
            .env("DATABASE_URL", &url)
            .output()
            .expect("run rustsso")
    };

    let created = rustsso(&[
        "break-glass",
        "challenge",
        "--realm",
        ADMIN,
        "--subject",
        &subject.to_string(),
        "--incident-ref",
        INCIDENT,
    ]);
    assert!(created.status.success(), "{created:?}");
    fs::write(path("challenge.json"), &created.stdout).unwrap();
    for id in ["alice", "bob", "carol"] {
        let signed = rustsso(&[
            "break-glass",
            "sign",
            "--challenge",
            &path("challenge.json"),
            "--key-id",
            id,
            "--key-file",
            &path(&format!("{id}.pk8")),
            "--out",
            &path(&format!("{id}.sig")),
        ]);
        assert!(signed.status.success(), "{signed:?}");
    }
    let invoke_args = [
        "break-glass",
        "invoke",
        "--challenge",
        &path("challenge.json"),
        "--incident-ref",
        INCIDENT,
        "--signature",
        &path("alice.sig"),
        "--signature",
        &path("bob.sig"),
        "--signature",
        &path("carol.sig"),
    ];

    let refused = rustsso(&invoke_args);
    assert_eq!(refused.status.code(), Some(1), "{refused:?}");
    assert_eq!(refused.stdout.len(), 0);
    let mut with_anchors = invoke_args.to_vec();
    let own_registry = path("custodians.json");
    with_anchors.extend(["--trust-anchors", &own_registry]);
    let usage = rustsso(&with_anchors);
    assert_eq!(usage.status.code(), Some(1), "{usage:?}");
    assert!(String::from_utf8_lossy(&usage.stderr).contains("unexpected argument"));
    assert_eq!(usage.stdout.len(), 0);

    let printed = format!(
        "{}{}",
        String::from_utf8_lossy(&refused.stderr),
        String::from_utf8_lossy(&usage.stderr)
    );
    if !Path::new(DEPLOYMENT_REGISTRY_PATH).exists() {
        assert!(
            printed.contains("custodian registry of this deployment"),
            "{printed}"
        );
    }
    assert!(
        !printed.contains(password.as_str()),
        "the database password was printed"
    );
    assert_eq!(h.state(subject).await, locked());
    let recorded: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_events \
         WHERE realm_id = $1 AND subject_sub = $2 AND event_type = 'break_glass.invoked'",
    )
    .bind(ADMIN)
    .bind(subject)
    .fetch_one(&h.owner)
    .await
    .unwrap();
    assert_eq!(recorded, 0);
}
