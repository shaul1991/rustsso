//! SEC-03 / SEC-13 against a live PostgreSQL 16.
//!
//! `DATABASE_URL` must name a role that owns the schema and may create roles (a superuser in
//! CI). The checks themselves run as the non-superuser roles `rustsso_app`,
//! `rustsso_realm_admin` and `rustsso_legal_hold`, because row-level security never restricts a superuser.
//!
//! Without `DATABASE_URL` at build time these tests are reported as ignored. In CI that is a
//! failure: see `live_tests_are_not_skipped_in_ci`.

use std::str::FromStr;

use serde_json::json;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use sqlx::{AssertSqlSafe, PgConnection, PgPool};
use sso_storage::{
    AuditOutcome, DbRole, NewAuditEvent, ShredOutcome, StorageError, append_audit_event,
    begin_realm_all_tenants_tx, begin_realm_tx, begin_tenant_tx, provision_login_role,
    run_migrations, shred_pii_key,
};
use time::OffsetDateTime;
use tokio::sync::OnceCell;
use uuid::Uuid;

const ADMIN: &str = "admin";
const ECOSYSTEM: &str = "ecosystem";

const INSUFFICIENT_PRIVILEGE: &str = "42501";
const FOREIGN_KEY_VIOLATION: &str = "23503";
const INVALID_TEXT_REPRESENTATION: &str = "22P02";
const AUDIT_IS_APPEND_ONLY: &str = "WORM1";
const SHRED_IS_FINAL: &str = "WORM2";
const LEGAL_HOLD_NOT_ISOLATED: &str = "LHACL";

const RLS_TABLES: [&str; 22] = [
    "subjects",
    "identities",
    "verification_claims",
    "consent_records",
    "pii_encryption_keys",
    "pii_vault",
    "webauthn_credentials",
    "recovery_codes",
    "recovery_cooldowns",
    "clients",
    "jwks_keys",
    "refresh_token_families",
    "impersonation_sessions",
    "pairwise_subject_map",
    "tenants",
    "tenant_memberships",
    "nhi_principals",
    "legacy_api_keys",
    "federated_idps",
    "hitl_approval_requests",
    "audit_events",
    "sms_rate_buckets",
];

/// Tables whose rows belong to a tenant. `seed_two_tenants` puts one row per tenant in each.
const TENANT_TABLES: [&str; 5] = [
    "tenants",
    "tenant_memberships",
    "federated_idps",
    "legacy_api_keys",
    "audit_events",
];

const TABLE_PRIVILEGES: [&str; 5] = ["SELECT", "INSERT", "UPDATE", "DELETE", "TRUNCATE"];

/// Login passwords of the three roles, generated per test run.
struct Passwords {
    app: String,
    realm_admin: String,
    legal_hold: String,
}

static BOOTSTRAP: OnceCell<Passwords> = OnceCell::const_new();

fn database_url() -> String {
    std::env::var("DATABASE_URL").expect("DATABASE_URL must point at a PostgreSQL 16 database")
}

async fn admin_pool() -> PgPool {
    PgPoolOptions::new()
        .max_connections(2)
        .connect(&database_url())
        .await
        .expect("connect as the DATABASE_URL role")
}

/// Migrates, seeds the two realms and enables login for both roles, once per test binary.
async fn bootstrap() -> &'static Passwords {
    BOOTSTRAP
        .get_or_init(|| async {
            let admin = admin_pool().await;
            let version: String = sqlx::query_scalar("SHOW server_version_num")
                .fetch_one(&admin)
                .await
                .unwrap();
            assert!(
                version.starts_with("16") && version.len() == 6,
                "not PostgreSQL 16: {version}"
            );

            run_migrations(&admin).await.expect("apply migrations");
            // Applying them again must be a no-op.
            run_migrations(&admin).await.expect("re-apply migrations");

            sqlx::query(
                "INSERT INTO realms (realm_id, kind, mfa_policy, session_idle_sec) VALUES \
                     ('admin', 'workforce_admin', 'required_passkey', 900), \
                     ('ecosystem', 'ecosystem', 'optional_step_up', 3600) \
                 ON CONFLICT (realm_id) DO NOTHING",
            )
            .execute(&admin)
            .await
            .expect("seed realms");

            let passwords = Passwords {
                app: Uuid::now_v7().simple().to_string(),
                realm_admin: Uuid::now_v7().simple().to_string(),
                legal_hold: Uuid::now_v7().simple().to_string(),
            };
            for (role, password) in [
                (DbRole::App, &passwords.app),
                (DbRole::RealmAdmin, &passwords.realm_admin),
                (DbRole::LegalHold, &passwords.legal_hold),
            ] {
                provision_login_role(&admin, role, password).await.unwrap();
            }
            admin.close().await;
            passwords
        })
        .await
}

async fn role_pool(role: DbRole, max_connections: u32) -> PgPool {
    let passwords = bootstrap().await;
    let password = match role {
        DbRole::App => &passwords.app,
        DbRole::RealmAdmin => &passwords.realm_admin,
        DbRole::LegalHold => &passwords.legal_hold,
    };
    let options = PgConnectOptions::from_str(&database_url())
        .expect("parse DATABASE_URL")
        .username(role.name())
        .password(password);
    PgPoolOptions::new()
        .max_connections(max_connections)
        .connect_with(options)
        .await
        .unwrap_or_else(|err| panic!("connect as {}: {err}", role.name()))
}

async fn app_pool() -> PgPool {
    role_pool(DbRole::App, 3).await
}

async fn realm_admin_pool() -> PgPool {
    role_pool(DbRole::RealmAdmin, 2).await
}

/// SQLSTATE of a failed `sso-storage` call.
fn storage_sqlstate<T: std::fmt::Debug>(result: Result<T, StorageError>) -> String {
    match result {
        Err(StorageError::Database(err)) => sqlstate::<()>(Err(err)),
        other => panic!("expected a database error, got {other:?}"),
    }
}

/// SQLSTATE of a failed statement.
fn sqlstate<T: std::fmt::Debug>(result: Result<T, sqlx::Error>) -> String {
    let err = result.expect_err("statement must fail");
    err.as_database_error()
        .and_then(sqlx::error::DatabaseError::code)
        .unwrap_or_else(|| panic!("not a database error: {err}"))
        .into_owned()
}

async fn count_all(conn: &mut PgConnection, table: &str) -> i64 {
    assert!(RLS_TABLES.contains(&table));
    sqlx::query_scalar(AssertSqlSafe(format!("SELECT count(*) FROM {table}")))
        .fetch_one(conn)
        .await
        .unwrap()
}

async fn count_by_tenant(conn: &mut PgConnection, table: &str, tenant_id: Uuid) -> i64 {
    assert!(RLS_TABLES.contains(&table));
    sqlx::query_scalar(AssertSqlSafe(format!(
        "SELECT count(*) FROM {table} WHERE tenant_id = $1"
    )))
    .bind(tenant_id)
    .fetch_one(conn)
    .await
    .unwrap()
}

/// Rows visible in `table`, and how many of them are not rows of `own` (another tenant's, or
/// realm-level ones).
async fn tenant_view(conn: &mut PgConnection, table: &str, own: Uuid) -> (i64, i64) {
    assert!(RLS_TABLES.contains(&table));
    sqlx::query_as(AssertSqlSafe(format!(
        "SELECT count(*), count(*) FILTER (WHERE tenant_id IS DISTINCT FROM $1) FROM {table}"
    )))
    .bind(own)
    .fetch_one(conn)
    .await
    .unwrap()
}

/// Rows visible in `table`, and how many of them belong to another realm than `realm`.
async fn realm_view(conn: &mut PgConnection, table: &str, realm: &str) -> (i64, i64) {
    assert!(RLS_TABLES.contains(&table));
    sqlx::query_as(AssertSqlSafe(format!(
        "SELECT count(*), count(*) FILTER (WHERE realm_id <> $1) FROM {table}"
    )))
    .bind(realm)
    .fetch_one(conn)
    .await
    .unwrap()
}

async fn count_by_sub(conn: &mut PgConnection, table: &str, sub: Uuid) -> i64 {
    assert!(RLS_TABLES.contains(&table));
    sqlx::query_scalar(AssertSqlSafe(format!(
        "SELECT count(*) FROM {table} WHERE sub = $1"
    )))
    .bind(sub)
    .fetch_one(conn)
    .await
    .unwrap()
}

/// A subject with one identity, a PII key and a PII vault row, written as the app role.
async fn seed_subject(app: &PgPool, realm: &str) -> Uuid {
    let sub = Uuid::now_v7();
    let mut tx = begin_realm_tx(app, realm).await.unwrap();
    sqlx::query(
        "INSERT INTO subjects (sub, realm_id, status, home_region, declared_country) \
         VALUES ($1, $2, 'active', 'KR', 'KR')",
    )
    .bind(sub)
    .bind(realm)
    .execute(&mut *tx)
    .await
    .unwrap();
    insert_identity(&mut tx, realm, sub).await.unwrap();
    sqlx::query("INSERT INTO pii_encryption_keys (sub, realm_id, wrapped_dek) VALUES ($1, $2, $3)")
        .bind(sub)
        .bind(realm)
        .bind(vec![0xA5_u8; 40])
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO pii_vault (sub, realm_id, encrypted_payload, nonce) VALUES ($1, $2, $3, $4)",
    )
    .bind(sub)
    .bind(realm)
    .bind(vec![0x5A_u8; 48])
    .bind(vec![0x01_u8; 12])
    .execute(&mut *tx)
    .await
    .unwrap();
    tx.commit().await.unwrap();
    sub
}

async fn insert_identity(
    conn: &mut PgConnection,
    realm: &str,
    sub: Uuid,
) -> Result<sqlx::postgres::PgQueryResult, sqlx::Error> {
    sqlx::query(
        "INSERT INTO identities (identity_id, realm_id, sub, provider, provider_sub) \
         VALUES ($1, $2, $3, 'google', $4)",
    )
    .bind(Uuid::now_v7())
    .bind(realm)
    .bind(sub)
    .bind(Uuid::now_v7().to_string())
    .execute(conn)
    .await
}

type Inserted = Result<sqlx::postgres::PgQueryResult, sqlx::Error>;

async fn insert_tenant(conn: &mut PgConnection, realm: &str, tenant_id: Uuid) -> Inserted {
    sqlx::query(
        "INSERT INTO tenants (tenant_id, realm_id, kind, home_region, status) \
         VALUES ($1, $2, 'seller_org', 'KR', 'active')",
    )
    .bind(tenant_id)
    .bind(realm)
    .execute(conn)
    .await
}

async fn seed_client(app: &PgPool, realm: &str) -> String {
    let client_id = format!("client-{}", Uuid::now_v7().simple());
    let mut tx = begin_realm_tx(app, realm).await.unwrap();
    sqlx::query(
        "INSERT INTO clients \
             (client_id, realm_id, tier, audience, redirect_uris, allowed_scopes, auth_methods, \
              config_sha256) \
         VALUES ($1, $2, 'first_party', 'api:' || $1, ARRAY['https://app.example.com/callback'], \
                 ARRAY['openid'], ARRAY['passkey'], repeat('0', 64))",
    )
    .bind(&client_id)
    .bind(realm)
    .execute(&mut *tx)
    .await
    .unwrap();
    tx.commit().await.unwrap();
    client_id
}

async fn insert_api_key(
    conn: &mut PgConnection,
    realm: &str,
    client_id: &str,
    tenant_id: Option<Uuid>,
    sub: Uuid,
) -> Inserted {
    sqlx::query(
        "INSERT INTO legacy_api_keys \
             (key_id, realm_id, client_id, tenant_id, mapped_sub, key_hash, scopes, sunset_at) \
         VALUES ($1, $2, $3, $4, $5, $6, ARRAY['orders:read'], now() + interval '90 days')",
    )
    .bind(Uuid::now_v7())
    .bind(realm)
    .bind(client_id)
    .bind(tenant_id)
    .bind(sub)
    .bind(Uuid::now_v7().as_bytes().to_vec())
    .execute(conn)
    .await
}

async fn insert_impersonation(
    conn: &mut PgConnection,
    imp_id: Uuid,
    (realm, actor_sub): (&str, Uuid),
    (target_realm, target_sub): (&str, Uuid),
) -> Inserted {
    sqlx::query(
        "INSERT INTO impersonation_sessions \
             (imp_id, realm_id, actor_sub, target_realm_id, target_sub, ticket_reason, expires_at) \
         VALUES ($1, $2, $3, $4, $5, 'TICKET-1', now() + interval '10 minutes')",
    )
    .bind(imp_id)
    .bind(realm)
    .bind(actor_sub)
    .bind(target_realm)
    .bind(target_sub)
    .execute(conn)
    .await
}

async fn insert_hitl_request(conn: &mut PgConnection, realm: &str, request_id: Uuid) -> Inserted {
    sqlx::query(
        "INSERT INTO hitl_approval_requests \
             (request_id, realm_id, action_kind, requested_by, target_summary, diff_sha256, status, \
              expires_at) \
         VALUES ($1, $2, 'jwks_retire', 'agent:test', '{}', repeat('0', 64), 'pending', \
                 now() + interval '1 hour')",
    )
    .bind(request_id)
    .bind(realm)
    .execute(conn)
    .await
}

/// Counts one SMS in today's bucket of `realm`.
async fn bump_sms_bucket(conn: &mut PgConnection, realm: &str) -> Inserted {
    sqlx::query(
        "INSERT INTO sms_rate_buckets (realm_id, country_code, bucket_start, sent_count) \
         VALUES ($1, 'KR', date_trunc('day', now() AT TIME ZONE 'UTC') AT TIME ZONE 'UTC', 1) \
         ON CONFLICT (realm_id, country_code, bucket_start) \
         DO UPDATE SET sent_count = sms_rate_buckets.sent_count + 1",
    )
    .bind(realm)
    .execute(conn)
    .await
}

/// A subject and two tenants of the ecosystem realm. Each tenant gets exactly one row in every
/// table of `TENANT_TABLES`, written as the app role inside that tenant's context.
struct TwoTenants {
    sub: Uuid,
    client_id: String,
    a: Uuid,
    b: Uuid,
}

async fn seed_two_tenants(app: &PgPool) -> TwoTenants {
    let seeded = TwoTenants {
        sub: seed_subject(app, ECOSYSTEM).await,
        client_id: seed_client(app, ECOSYSTEM).await,
        a: Uuid::now_v7(),
        b: Uuid::now_v7(),
    };
    for tenant in [seeded.a, seeded.b] {
        let mut tx = begin_tenant_tx(app, ECOSYSTEM, tenant).await.unwrap();
        insert_tenant(&mut tx, ECOSYSTEM, tenant).await.unwrap();
        insert_membership(&mut tx, ECOSYSTEM, tenant, seeded.sub)
            .await
            .unwrap();
        insert_federated_idp(&mut tx, ECOSYSTEM, tenant)
            .await
            .unwrap();
        insert_api_key(
            &mut tx,
            ECOSYSTEM,
            &seeded.client_id,
            Some(tenant),
            seeded.sub,
        )
        .await
        .unwrap();
        // The tenant of the event comes from the transaction.
        append_audit_event(&mut tx, &audit_event("test.tenant", Some(seeded.sub)))
            .await
            .unwrap();
        tx.commit().await.unwrap();
    }
    seeded
}

async fn insert_membership(
    conn: &mut PgConnection,
    realm: &str,
    tenant_id: Uuid,
    sub: Uuid,
) -> Result<sqlx::postgres::PgQueryResult, sqlx::Error> {
    sqlx::query(
        "INSERT INTO tenant_memberships \
             (membership_id, realm_id, tenant_id, sub, app_id, role_key, permissions, granted_by_sub) \
         VALUES ($1, $2, $3, $4, '*', 'org_owner', ARRAY['orders:read'], $4)",
    )
    .bind(Uuid::now_v7())
    .bind(realm)
    .bind(tenant_id)
    .bind(sub)
    .execute(conn)
    .await
}

async fn insert_federated_idp(
    conn: &mut PgConnection,
    realm: &str,
    tenant_id: Uuid,
) -> Result<sqlx::postgres::PgQueryResult, sqlx::Error> {
    sqlx::query(
        "INSERT INTO federated_idps \
             (fed_id, realm_id, tenant_id, protocol, issuer_url, config_json, config_sha256) \
         VALUES ($1, $2, $3, 'oidc', 'https://idp.example.com', '{}', repeat('0', 64))",
    )
    .bind(format!("fed-{}", Uuid::now_v7().simple()))
    .bind(realm)
    .bind(tenant_id)
    .execute(conn)
    .await
}

fn audit_event(event_type: &str, subject_sub: Option<Uuid>) -> NewAuditEvent<'_> {
    NewAuditEvent {
        tenant_id: None,
        subject_sub,
        actor_sub: None,
        auth_method: "passkey",
        event_type,
        outcome: AuditOutcome::Allow,
        ip_country: Some("KR"),
        metadata: json!({"test": "live_pg_rls"}),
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

#[tokio::test]
#[cfg_attr(not(live_pg), ignore = "DATABASE_URL is not set")]
async fn checks_run_as_restricted_roles() {
    for role in [DbRole::App, DbRole::RealmAdmin, DbRole::LegalHold] {
        let pool = role_pool(role, 1).await;
        let (current_user, unrestricted, can_login): (String, bool, bool) = sqlx::query_as(
            "SELECT rolname::text, rolsuper OR rolbypassrls OR rolcreaterole, rolcanlogin \
             FROM pg_roles WHERE rolname = current_user",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(current_user, role.name());
        assert!(!unrestricted && can_login, "{current_user}");

        // Each role is a member of itself only.
        let memberships: (bool, bool, bool) = sqlx::query_as(
            "SELECT pg_has_role(current_user, 'rustsso_app', 'MEMBER'), \
                    pg_has_role(current_user, 'rustsso_realm_admin', 'MEMBER'), \
                    pg_has_role(current_user, 'rustsso_legal_hold', 'MEMBER')",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        let expected = (
            role == DbRole::App,
            role == DbRole::RealmAdmin,
            role == DbRole::LegalHold,
        );
        assert_eq!(memberships, expected, "{current_user}");
    }

    // Every protected table is both ENABLEd and FORCEd in the live catalog.
    let app = app_pool().await;
    let protected: Vec<(String, bool, bool, i64)> = sqlx::query_as(
        "SELECT c.relname::text, c.relrowsecurity, c.relforcerowsecurity, \
                (SELECT count(*) FROM pg_policy p WHERE p.polrelid = c.oid) \
         FROM pg_class c \
         WHERE c.relnamespace = 'public'::regnamespace AND c.relkind = 'r' \
           AND (c.relrowsecurity OR c.relforcerowsecurity) \
         ORDER BY 1",
    )
    .fetch_all(&app)
    .await
    .unwrap();
    let mut expected = RLS_TABLES.to_vec();
    // Snapshot history is global, but legacy recovery records are private.
    expected.push("reconcile_snapshots");
    // Admin sessions are out of the request-handling role's reach, so not in the list it reads.
    expected.push("admin_sessions");
    // Added by migration 0005; realm isolation is covered by `totp_enrollments_are_isolated`.
    expected.push("totp_enrollments");
    // Added by migration 0006; covered by `portal_sessions_and_invites_are_isolated`.
    expected.extend(["user_portal_sessions", "realm_signup_invites"]);
    // Added by migration 0007; covered by `realms_do_not_reach_each_other` (live_pg_v12_v13).
    let enterprise = "ephemeral_state_entries realm_signing_keys organizations \
        organization_domains organization_memberships scim_groups scim_group_members \
        auth_rate_limit_buckets";
    expected.extend(enterprise.split(' '));
    expected.sort_unstable();
    assert_eq!(
        protected
            .iter()
            .map(|row| row.0.as_str())
            .collect::<Vec<_>>(),
        expected
    );
    for (table, enabled, forced, policies) in protected {
        assert!(enabled && forced, "{table}");
        let expected = match table.as_str() {
            "impersonation_sessions"
            | "audit_events"
            | "refresh_token_families"
            | "ephemeral_state_entries" => 2,
            _ => 1,
        };
        assert_eq!(policies, expected, "{table}");
    }
}

/// SEC-03 (1): without `app.realm_id`, every protected table is empty and read-only.
#[tokio::test]
#[cfg_attr(not(live_pg), ignore = "DATABASE_URL is not set")]
async fn missing_realm_context_fails_closed() {
    let app = app_pool().await;
    let sub = seed_subject(&app, ECOSYSTEM).await;

    // Control: the rows exist and are visible in their own realm.
    let mut tx = begin_realm_tx(&app, ECOSYSTEM).await.unwrap();
    for table in ["subjects", "identities", "pii_encryption_keys", "pii_vault"] {
        assert_eq!(count_by_sub(&mut tx, table, sub).await, 1, "{table}");
    }
    tx.rollback().await.unwrap();

    // No transaction context at all.
    let mut conn = app.acquire().await.unwrap();
    for table in RLS_TABLES {
        assert_eq!(
            count_all(&mut conn, table).await,
            0,
            "{table} leaked without realm context"
        );
    }
    drop(conn);

    // Explicitly empty, blank and unknown realm ids.
    for realm in ["", " ", "no-such-realm"] {
        let mut tx = app.begin().await.unwrap();
        sqlx::query("SELECT set_config('app.realm_id', $1, true)")
            .bind(realm)
            .execute(&mut *tx)
            .await
            .unwrap();
        for table in ["subjects", "identities", "pii_vault"] {
            assert_eq!(
                count_all(&mut tx, table).await,
                0,
                "{table} leaked for realm {realm:?}"
            );
        }
    }

    // Writes without context: INSERT is rejected, UPDATE / DELETE match nothing.
    let mut tx = app.begin().await.unwrap();
    let insert = sqlx::query(
        "INSERT INTO subjects (sub, realm_id, status, home_region, declared_country) \
         VALUES ($1, 'ecosystem', 'active', 'KR', 'KR')",
    )
    .bind(Uuid::now_v7())
    .execute(&mut *tx)
    .await;
    assert_eq!(sqlstate(insert), INSUFFICIENT_PRIVILEGE);
    drop(tx);

    for statement in [
        "UPDATE subjects SET status = 'suspended' WHERE sub = $1",
        "DELETE FROM pii_vault WHERE sub = $1",
    ] {
        let touched = sqlx::query(statement)
            .bind(sub)
            .execute(&app)
            .await
            .unwrap()
            .rows_affected();
        assert_eq!(touched, 0, "{statement}");
    }
}

/// SEC-03 (2): rows of the admin realm and the ecosystem realm never cross.
#[tokio::test]
#[cfg_attr(not(live_pg), ignore = "DATABASE_URL is not set")]
async fn realms_are_isolated_from_each_other() {
    let app = app_pool().await;
    let admin_sub = seed_subject(&app, ADMIN).await;
    let ecosystem_sub = seed_subject(&app, ECOSYSTEM).await;

    for (realm, own_sub, foreign_sub) in [
        (ADMIN, admin_sub, ecosystem_sub),
        (ECOSYSTEM, ecosystem_sub, admin_sub),
    ] {
        let mut tx = begin_realm_tx(&app, realm).await.unwrap();
        for table in ["subjects", "identities", "pii_encryption_keys", "pii_vault"] {
            assert_eq!(
                count_by_sub(&mut tx, table, own_sub).await,
                1,
                "{realm}/{table}"
            );
            assert_eq!(
                count_by_sub(&mut tx, table, foreign_sub).await,
                0,
                "{realm}/{table}"
            );

            // Leak rate over everything this realm can see: 0 foreign rows out of `visible`.
            let (visible, foreign): (i64, i64) = sqlx::query_as(AssertSqlSafe(format!(
                "SELECT count(*), count(*) FILTER (WHERE realm_id <> $1) FROM {table}"
            )))
            .bind(realm)
            .fetch_one(&mut *tx)
            .await
            .unwrap();
            assert!(visible >= 1, "{realm}/{table}");
            assert_eq!(
                foreign, 0,
                "{realm}/{table}: {foreign} of {visible} rows leaked"
            );
        }

        // Cross-realm writes match nothing.
        for statement in [
            "UPDATE subjects SET status = 'suspended' WHERE sub = $1",
            "UPDATE pii_vault SET nonce = nonce WHERE sub = $1",
            "DELETE FROM identities WHERE sub = $1",
        ] {
            let touched = sqlx::query(statement)
                .bind(foreign_sub)
                .execute(&mut *tx)
                .await
                .unwrap()
                .rows_affected();
            assert_eq!(touched, 0, "{realm}: {statement}");
        }
        tx.commit().await.unwrap();

        // A row cannot be written into the other realm ...
        let other_realm = if realm == ADMIN { ECOSYSTEM } else { ADMIN };
        let mut tx = begin_realm_tx(&app, realm).await.unwrap();
        let smuggled = insert_identity(&mut tx, other_realm, foreign_sub).await;
        assert_eq!(sqlstate(smuggled), INSUFFICIENT_PRIVILEGE, "{realm}");
        drop(tx);

        // ... nor attached, inside this realm, to a subject of the other realm.
        let mut tx = begin_realm_tx(&app, realm).await.unwrap();
        let attached = insert_identity(&mut tx, realm, foreign_sub).await;
        assert_eq!(sqlstate(attached), FOREIGN_KEY_VIOLATION, "{realm}");
        drop(tx);
    }

    // Nothing above changed the other realm's rows.
    let mut tx = begin_realm_tx(&app, ECOSYSTEM).await.unwrap();
    let status: String = sqlx::query_scalar("SELECT status FROM subjects WHERE sub = $1")
        .bind(ecosystem_sub)
        .fetch_one(&mut *tx)
        .await
        .unwrap();
    assert_eq!(status, "active");
    assert_eq!(count_by_sub(&mut tx, "identities", ecosystem_sub).await, 1);
}

/// SEC-03 (3): in an ordinary tenant context only that tenant's rows exist, in every
/// tenant-scoped table including `tenants` and `audit_events`.
#[tokio::test]
#[cfg_attr(not(live_pg), ignore = "DATABASE_URL is not set")]
async fn tenants_are_isolated_from_each_other() {
    let app = app_pool().await;
    let seeded = seed_two_tenants(&app).await;

    for (own, other) in [(seeded.a, seeded.b), (seeded.b, seeded.a)] {
        let mut tx = begin_tenant_tx(&app, ECOSYSTEM, own).await.unwrap();
        for table in TENANT_TABLES {
            // Exactly the one row of this tenant; no other tenant's and no realm-level row.
            assert_eq!(tenant_view(&mut tx, table, own).await, (1, 0), "{table}");
            assert_eq!(count_by_tenant(&mut tx, table, other).await, 0, "{table}");
        }

        // Mutations aimed at the other tenant match nothing.
        for statement in [
            "UPDATE tenants SET status = 'suspended' WHERE tenant_id = $1",
            "DELETE FROM tenants WHERE tenant_id = $1",
            "UPDATE tenant_memberships SET revoked_at = now() WHERE tenant_id = $1",
            "DELETE FROM federated_idps WHERE tenant_id = $1",
            "DELETE FROM legacy_api_keys WHERE tenant_id = $1",
        ] {
            let touched = sqlx::query(statement)
                .bind(other)
                .execute(&mut *tx)
                .await
                .unwrap()
                .rows_affected();
            assert_eq!(touched, 0, "{statement}");
        }
        tx.commit().await.unwrap();
    }

    // Both tenants are intact afterwards.
    for tenant in [seeded.a, seeded.b] {
        let mut tx = begin_tenant_tx(&app, ECOSYSTEM, tenant).await.unwrap();
        for table in TENANT_TABLES {
            assert_eq!(count_by_tenant(&mut tx, table, tenant).await, 1, "{table}");
        }
        let untouched: (String, bool) = sqlx::query_as(
            "SELECT t.status, m.revoked_at IS NULL \
             FROM tenants t JOIN tenant_memberships m USING (tenant_id) WHERE t.tenant_id = $1",
        )
        .bind(tenant)
        .fetch_one(&mut *tx)
        .await
        .unwrap();
        assert_eq!(untouched, ("active".to_owned(), true));
    }
}

/// SEC-03 (3): a tenant context cannot write a row for another tenant, nor a realm-level row.
#[tokio::test]
#[cfg_attr(not(live_pg), ignore = "DATABASE_URL is not set")]
async fn tenant_context_rejects_cross_tenant_writes() {
    let app = app_pool().await;
    let seeded = seed_two_tenants(&app).await;
    let (own, other) = (seeded.a, seeded.b);
    let tenant_tx = || begin_tenant_tx(&app, ECOSYSTEM, own);

    let mut tx = tenant_tx().await.unwrap();
    let new_tenant = insert_tenant(&mut tx, ECOSYSTEM, Uuid::now_v7()).await;
    assert_eq!(sqlstate(new_tenant), INSUFFICIENT_PRIVILEGE);
    drop(tx);

    let mut tx = tenant_tx().await.unwrap();
    let membership = insert_membership(&mut tx, ECOSYSTEM, other, seeded.sub).await;
    assert_eq!(sqlstate(membership), INSUFFICIENT_PRIVILEGE);
    drop(tx);

    let mut tx = tenant_tx().await.unwrap();
    let idp = insert_federated_idp(&mut tx, ECOSYSTEM, other).await;
    assert_eq!(sqlstate(idp), INSUFFICIENT_PRIVILEGE);
    drop(tx);

    for key_tenant in [Some(other), None] {
        let mut tx = tenant_tx().await.unwrap();
        let key = insert_api_key(
            &mut tx,
            ECOSYSTEM,
            &seeded.client_id,
            key_tenant,
            seeded.sub,
        )
        .await;
        assert_eq!(sqlstate(key), INSUFFICIENT_PRIVILEGE, "{key_tenant:?}");
    }

    // Audit events: through the helper and with raw SQL, for the other tenant and for none.
    let mut tx = tenant_tx().await.unwrap();
    let mut event = audit_event("test.cross_tenant", None);
    event.tenant_id = Some(other);
    let appended = append_audit_event(&mut tx, &event).await;
    assert_eq!(storage_sqlstate(appended), INSUFFICIENT_PRIVILEGE);
    drop(tx);

    for tenant_id in [Some(other), None] {
        let mut tx = tenant_tx().await.unwrap();
        let forged = sqlx::query(
            "INSERT INTO audit_events (realm_id, tenant_id, auth_method, event_type, outcome) \
             VALUES ('ecosystem', $1, 'passkey', 'test.cross_tenant', 'allow')",
        )
        .bind(tenant_id)
        .execute(&mut *tx)
        .await;
        assert_eq!(sqlstate(forged), INSUFFICIENT_PRIVILEGE, "{tenant_id:?}");
    }

    // An own row cannot be handed to the other tenant either.
    let mut tx = tenant_tx().await.unwrap();
    let moved = sqlx::query("UPDATE tenant_memberships SET tenant_id = $1")
        .bind(other)
        .execute(&mut *tx)
        .await;
    assert_eq!(sqlstate(moved), INSUFFICIENT_PRIVILEGE);
    drop(tx);

    // Nothing reached the other tenant.
    let mut tx = begin_tenant_tx(&app, ECOSYSTEM, other).await.unwrap();
    for table in TENANT_TABLES {
        assert_eq!(tenant_view(&mut tx, table, other).await, (1, 0), "{table}");
    }
}

/// SEC-03 (3): a realm context without a tenant reaches realm-level rows only.
#[tokio::test]
#[cfg_attr(not(live_pg), ignore = "DATABASE_URL is not set")]
async fn realm_context_without_tenant_sees_no_tenant_rows() {
    let app = app_pool().await;
    let seeded = seed_two_tenants(&app).await;

    // Realm-level rows: an audit event and an API key that belong to no tenant.
    let mut tx = begin_realm_tx(&app, ECOSYSTEM).await.unwrap();
    append_audit_event(&mut tx, &audit_event("test.realm_level", Some(seeded.sub)))
        .await
        .unwrap();
    insert_api_key(&mut tx, ECOSYSTEM, &seeded.client_id, None, seeded.sub)
        .await
        .unwrap();
    tx.commit().await.unwrap();

    let mut tx = begin_realm_tx(&app, ECOSYSTEM).await.unwrap();
    for table in ["tenants", "tenant_memberships", "federated_idps"] {
        assert_eq!(
            count_all(&mut tx, table).await,
            0,
            "{table} leaked without tenant context"
        );
    }
    for table in ["legacy_api_keys", "audit_events"] {
        let (visible, of_a_tenant): (i64, i64) = sqlx::query_as(AssertSqlSafe(format!(
            "SELECT count(*), count(*) FILTER (WHERE tenant_id IS NOT NULL) FROM {table}"
        )))
        .fetch_one(&mut *tx)
        .await
        .unwrap();
        assert!(visible >= 1, "{table}: realm-level rows must stay visible");
        assert_eq!(of_a_tenant, 0, "{table} leaked without tenant context");
    }
    drop(tx);

    // No tenant row can be written from here.
    let mut tx = begin_realm_tx(&app, ECOSYSTEM).await.unwrap();
    let tenant = insert_tenant(&mut tx, ECOSYSTEM, Uuid::now_v7()).await;
    assert_eq!(sqlstate(tenant), INSUFFICIENT_PRIVILEGE);
    drop(tx);
    let mut tx = begin_realm_tx(&app, ECOSYSTEM).await.unwrap();
    let membership = insert_membership(&mut tx, ECOSYSTEM, seeded.a, seeded.sub).await;
    assert_eq!(sqlstate(membership), INSUFFICIENT_PRIVILEGE);
    drop(tx);
    let mut tx = begin_realm_tx(&app, ECOSYSTEM).await.unwrap();
    let mut event = audit_event("test.no_tenant_context", None);
    event.tenant_id = Some(seeded.a);
    let appended = append_audit_event(&mut tx, &event).await;
    assert_eq!(storage_sqlstate(appended), INSUFFICIENT_PRIVILEGE);
    drop(tx);

    // The same tenant id under the other realm sees nothing.
    let mut tx = begin_tenant_tx(&app, ADMIN, seeded.a).await.unwrap();
    for table in TENANT_TABLES {
        assert_eq!(
            count_all(&mut tx, table).await,
            0,
            "{table} leaked across realms"
        );
    }
    drop(tx);

    // A tenant id that is not a UUID is an error, never "all tenants".
    let mut tx = app.begin().await.unwrap();
    sqlx::query(
        "SELECT set_config('app.realm_id', 'ecosystem', true), \
                set_config('app.tenant_id', 'not-a-uuid', true)",
    )
    .execute(&mut *tx)
    .await
    .unwrap();
    let garbage = sqlx::query("SELECT count(*) FROM tenant_memberships")
        .execute(&mut *tx)
        .await;
    assert_eq!(sqlstate(garbage), INVALID_TEXT_REPRESENTATION);
}

/// The all-tenant scope belongs to `rustsso_realm_admin`. `rustsso_app` cannot obtain it by
/// choosing session settings or by switching role.
#[tokio::test]
#[cfg_attr(not(live_pg), ignore = "DATABASE_URL is not set")]
async fn app_role_cannot_escalate_to_all_tenants() {
    let app = app_pool().await;
    let seeded = seed_two_tenants(&app).await;

    // The helper refuses outright.
    let refused = begin_realm_all_tenants_tx(&app, ECOSYSTEM).await;
    assert!(
        matches!(refused, Err(StorageError::RealmAdminRoleRequired)),
        "{refused:?}"
    );

    // Setting the scope by hand changes nothing: still no tenant row.
    for tenant_id in ["", " "] {
        let mut tx = app.begin().await.unwrap();
        sqlx::query(
            "SELECT set_config('app.realm_id', 'ecosystem', true), \
                    set_config('app.tenant_id', $1, true), \
                    set_config('app.tenant_scope', 'all', true)",
        )
        .bind(tenant_id.trim())
        .execute(&mut *tx)
        .await
        .unwrap();
        for table in TENANT_TABLES {
            for tenant in [seeded.a, seeded.b] {
                assert_eq!(count_by_tenant(&mut tx, table, tenant).await, 0, "{table}");
            }
        }
        let write = insert_membership(&mut tx, ECOSYSTEM, seeded.a, seeded.sub).await;
        assert_eq!(sqlstate(write), INSUFFICIENT_PRIVILEGE);
    }

    // With a tenant named, the scope setting does not widen the view beyond that tenant.
    let mut tx = begin_tenant_tx(&app, ECOSYSTEM, seeded.a).await.unwrap();
    sqlx::query("SELECT set_config('app.tenant_scope', 'all', true)")
        .execute(&mut *tx)
        .await
        .unwrap();
    for table in TENANT_TABLES {
        assert_eq!(
            tenant_view(&mut tx, table, seeded.a).await,
            (1, 0),
            "{table}"
        );
    }
    drop(tx);

    // The role cannot be assumed.
    for statement in [
        "SET ROLE rustsso_realm_admin",
        "SET SESSION AUTHORIZATION rustsso_realm_admin",
        "GRANT rustsso_realm_admin TO rustsso_app",
    ] {
        let result = sqlx::query(statement).execute(&app).await;
        assert_eq!(sqlstate(result), INSUFFICIENT_PRIVILEGE, "{statement}");
    }
    let escalated: bool =
        sqlx::query_scalar("SELECT pg_has_role(current_user, 'rustsso_realm_admin', 'MEMBER')")
            .fetch_one(&app)
            .await
            .unwrap();
    assert!(!escalated);
}

/// `rustsso_realm_admin` sees every tenant of the realm it names, and nothing else.
#[tokio::test]
#[cfg_attr(not(live_pg), ignore = "DATABASE_URL is not set")]
async fn realm_admin_role_spans_tenants_of_one_realm() {
    let app = app_pool().await;
    let realm_admin = realm_admin_pool().await;
    let seeded = seed_two_tenants(&app).await;

    let mut tx = begin_realm_all_tenants_tx(&realm_admin, ECOSYSTEM)
        .await
        .unwrap();
    for table in TENANT_TABLES {
        for tenant in [seeded.a, seeded.b] {
            assert_eq!(count_by_tenant(&mut tx, table, tenant).await, 1, "{table}");
        }
        let (visible, foreign) = realm_view(&mut tx, table, ECOSYSTEM).await;
        assert!(visible >= 2, "{table}");
        assert_eq!(
            foreign, 0,
            "{table}: {foreign} of {visible} rows leaked across realms"
        );
    }
    assert_eq!(
        count_by_sub(&mut tx, "tenant_memberships", seeded.sub).await,
        2
    );
    drop(tx);

    // The other realm, even with the all-tenant scope.
    let mut tx = begin_realm_all_tenants_tx(&realm_admin, ADMIN)
        .await
        .unwrap();
    for table in TENANT_TABLES {
        for tenant in [seeded.a, seeded.b] {
            assert_eq!(count_by_tenant(&mut tx, table, tenant).await, 0, "{table}");
        }
    }
    drop(tx);

    // Without the explicit scope the role is as confined as rustsso_app.
    let mut tx = begin_realm_tx(&realm_admin, ECOSYSTEM).await.unwrap();
    for table in ["tenants", "tenant_memberships", "federated_idps"] {
        assert_eq!(count_all(&mut tx, table).await, 0, "{table}");
    }
    drop(tx);
    let mut tx = begin_tenant_tx(&realm_admin, ECOSYSTEM, seeded.a)
        .await
        .unwrap();
    for table in TENANT_TABLES {
        assert_eq!(
            tenant_view(&mut tx, table, seeded.a).await,
            (1, 0),
            "{table}"
        );
    }
    drop(tx);

    // And without any context it fails closed like every other role.
    let mut conn = realm_admin.acquire().await.unwrap();
    for table in RLS_TABLES {
        assert_eq!(
            count_all(&mut conn, table).await,
            0,
            "{table} leaked without realm context"
        );
    }
}

/// `impersonation_sessions`, `legacy_api_keys`, `hitl_approval_requests` and
/// `sms_rate_buckets` are empty and read-only without a realm context, and realm-isolated.
#[tokio::test]
#[cfg_attr(not(live_pg), ignore = "DATABASE_URL is not set")]
async fn operational_tables_fail_closed() {
    let app = app_pool().await;
    let operator = seed_subject(&app, ADMIN).await;
    let target = seed_subject(&app, ECOSYSTEM).await;
    let client_id = seed_client(&app, ECOSYSTEM).await;
    let (imp_id, request_id) = (Uuid::now_v7(), Uuid::now_v7());

    let mut tx = begin_realm_tx(&app, ADMIN).await.unwrap();
    insert_impersonation(&mut tx, imp_id, (ADMIN, operator), (ECOSYSTEM, target))
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let mut tx = begin_realm_tx(&app, ECOSYSTEM).await.unwrap();
    insert_api_key(&mut tx, ECOSYSTEM, &client_id, None, target)
        .await
        .unwrap();
    insert_hitl_request(&mut tx, ECOSYSTEM, request_id)
        .await
        .unwrap();
    bump_sms_bucket(&mut tx, ECOSYSTEM).await.unwrap();
    tx.commit().await.unwrap();

    let tables = [
        "impersonation_sessions",
        "legacy_api_keys",
        "hitl_approval_requests",
        "sms_rate_buckets",
    ];

    // Control: the rows exist in the realm that owns them.
    let mut tx = begin_realm_tx(&app, ECOSYSTEM).await.unwrap();
    for table in &tables[1..] {
        let (visible, foreign) = realm_view(&mut tx, table, ECOSYSTEM).await;
        assert!(visible >= 1, "{table}");
        assert_eq!(
            foreign, 0,
            "{table}: {foreign} of {visible} rows leaked across realms"
        );
    }
    drop(tx);

    // The other realm sees none of them.
    let mut tx = begin_realm_tx(&app, ADMIN).await.unwrap();
    for table in &tables[1..] {
        let (_, foreign) = realm_view(&mut tx, table, ADMIN).await;
        assert_eq!(foreign, 0, "{table} leaked across realms");
    }
    let foreign_request: i64 =
        sqlx::query_scalar("SELECT count(*) FROM hitl_approval_requests WHERE request_id = $1")
            .bind(request_id)
            .fetch_one(&mut *tx)
            .await
            .unwrap();
    assert_eq!(foreign_request, 0);
    drop(tx);

    // No context: nothing to read, nothing to write.
    let mut conn = app.acquire().await.unwrap();
    for table in tables {
        assert_eq!(
            count_all(&mut conn, table).await,
            0,
            "{table} leaked without realm context"
        );
    }
    let key = insert_api_key(&mut conn, ECOSYSTEM, &client_id, None, target).await;
    assert_eq!(sqlstate(key), INSUFFICIENT_PRIVILEGE);
    let request = insert_hitl_request(&mut conn, ECOSYSTEM, Uuid::now_v7()).await;
    assert_eq!(sqlstate(request), INSUFFICIENT_PRIVILEGE);
    let bucket = bump_sms_bucket(&mut conn, ECOSYSTEM).await;
    assert_eq!(sqlstate(bucket), INSUFFICIENT_PRIVILEGE);
    let session = insert_impersonation(
        &mut conn,
        Uuid::now_v7(),
        (ADMIN, operator),
        (ECOSYSTEM, target),
    )
    .await;
    assert_eq!(sqlstate(session), INSUFFICIENT_PRIVILEGE);
    for statement in [
        "UPDATE impersonation_sessions SET revoked_at = now()",
        "DELETE FROM legacy_api_keys",
        "UPDATE hitl_approval_requests SET status = 'approved', approved_by_subs = ARRAY[gen_random_uuid()]",
        "UPDATE sms_rate_buckets SET sent_count = 0",
    ] {
        let touched = sqlx::query(statement)
            .execute(&mut *conn)
            .await
            .unwrap()
            .rows_affected();
        assert_eq!(touched, 0, "{statement}");
    }
}

/// An impersonation session belongs to the operator's realm; the target realm can read it
/// but neither create, change nor remove it.
#[tokio::test]
#[cfg_attr(not(live_pg), ignore = "DATABASE_URL is not set")]
async fn impersonation_sessions_are_owned_by_the_operator_realm() {
    let app = app_pool().await;
    let operator = seed_subject(&app, ADMIN).await;
    let target = seed_subject(&app, ECOSYSTEM).await;
    let imp_id = Uuid::now_v7();
    let by_id = "SELECT count(*) FROM impersonation_sessions WHERE imp_id = $1";

    let mut tx = begin_realm_tx(&app, ADMIN).await.unwrap();
    insert_impersonation(&mut tx, imp_id, (ADMIN, operator), (ECOSYSTEM, target))
        .await
        .unwrap();
    tx.commit().await.unwrap();

    // The target realm: read-only.
    let mut tx = begin_realm_tx(&app, ECOSYSTEM).await.unwrap();
    let visible: i64 = sqlx::query_scalar(by_id)
        .bind(imp_id)
        .fetch_one(&mut *tx)
        .await
        .unwrap();
    assert_eq!(visible, 1);
    for statement in [
        "UPDATE impersonation_sessions SET read_only = false WHERE imp_id = $1",
        "UPDATE impersonation_sessions SET revoked_at = now() WHERE imp_id = $1",
        "DELETE FROM impersonation_sessions WHERE imp_id = $1",
    ] {
        let touched = sqlx::query(statement)
            .bind(imp_id)
            .execute(&mut *tx)
            .await
            .unwrap()
            .rows_affected();
        assert_eq!(touched, 0, "{statement}");
    }
    drop(tx);

    // The target realm cannot open a session, under its own realm or the operator's.
    let mut tx = begin_realm_tx(&app, ECOSYSTEM).await.unwrap();
    let forged = insert_impersonation(
        &mut tx,
        Uuid::now_v7(),
        (ADMIN, operator),
        (ECOSYSTEM, target),
    )
    .await;
    assert_eq!(sqlstate(forged), INSUFFICIENT_PRIVILEGE);
    drop(tx);
    let mut tx = begin_realm_tx(&app, ECOSYSTEM).await.unwrap();
    let mislabelled = insert_impersonation(
        &mut tx,
        Uuid::now_v7(),
        (ECOSYSTEM, operator),
        (ECOSYSTEM, target),
    )
    .await;
    assert_eq!(sqlstate(mislabelled), FOREIGN_KEY_VIOLATION);
    drop(tx);

    // The operator's realm still owns an unchanged session and can revoke it.
    let mut tx = begin_realm_tx(&app, ADMIN).await.unwrap();
    let state: (bool, bool) = sqlx::query_as(
        "SELECT read_only, revoked_at IS NULL FROM impersonation_sessions WHERE imp_id = $1",
    )
    .bind(imp_id)
    .fetch_one(&mut *tx)
    .await
    .unwrap();
    assert_eq!(state, (true, true));
    let revoked =
        sqlx::query("UPDATE impersonation_sessions SET revoked_at = now() WHERE imp_id = $1")
            .bind(imp_id)
            .execute(&mut *tx)
            .await
            .unwrap();
    assert_eq!(revoked.rows_affected(), 1);
}

/// The context set by `begin_*_tx` ends with the transaction and never sticks to the pooled
/// connection.
#[tokio::test]
#[cfg_attr(not(live_pg), ignore = "DATABASE_URL is not set")]
async fn realm_context_does_not_outlive_its_transaction() {
    // One connection, so every statement below reuses the same session.
    let app = role_pool(DbRole::App, 1).await;
    let sub = seed_subject(&app, ECOSYSTEM).await;
    let tenant = Uuid::now_v7();

    let mut finished = Vec::new();
    let mut tx = begin_tenant_tx(&app, ECOSYSTEM, tenant).await.unwrap();
    assert_eq!(count_by_sub(&mut tx, "subjects", sub).await, 1);
    finished.push(
        sqlx::query_scalar::<_, i32>("SELECT pg_backend_pid()")
            .fetch_one(&mut *tx)
            .await,
    );
    tx.commit().await.unwrap();

    let mut tx = begin_realm_tx(&app, ADMIN).await.unwrap();
    finished.push(
        sqlx::query_scalar::<_, i32>("SELECT pg_backend_pid()")
            .fetch_one(&mut *tx)
            .await,
    );
    tx.rollback().await.unwrap();

    let mut tx = begin_realm_tx(&app, ECOSYSTEM).await.unwrap();
    finished.push(
        sqlx::query_scalar::<_, i32>("SELECT pg_backend_pid()")
            .fetch_one(&mut *tx)
            .await,
    );
    drop(tx); // rolled back when the connection returns to the pool

    let mut conn = app.acquire().await.unwrap();
    let (pid, realm, tenant_id, scope): (i32, Option<String>, Option<String>, Option<String>) =
        sqlx::query_as(
            "SELECT pg_backend_pid(), current_setting('app.realm_id', true), \
                    current_setting('app.tenant_id', true), current_setting('app.tenant_scope', true)",
        )
        .fetch_one(&mut *conn)
        .await
        .unwrap();
    for earlier in finished {
        assert_eq!(
            earlier.unwrap(),
            pid,
            "the pool handed out a different session"
        );
    }
    for leftover in [realm, tenant_id, scope] {
        assert!(
            leftover.as_deref().is_none_or(str::is_empty),
            "context leaked: {leftover:?}"
        );
    }
    for table in ["subjects", "identities", "pii_vault", "tenants"] {
        assert_eq!(count_all(&mut conn, table).await, 0, "{table}");
    }
}

/// `audit_events` is write-once: UPDATE / DELETE / TRUNCATE fail for every role.
#[tokio::test]
#[cfg_attr(not(live_pg), ignore = "DATABASE_URL is not set")]
async fn audit_events_are_append_only() {
    let app = app_pool().await;
    let admin = admin_pool().await;
    let sub = seed_subject(&app, ECOSYSTEM).await;

    let mut tx = begin_realm_tx(&app, ECOSYSTEM).await.unwrap();
    let receipt = append_audit_event(&mut tx, &audit_event("test.worm", Some(sub)))
        .await
        .unwrap();
    tx.commit().await.unwrap();
    assert!((OffsetDateTime::now_utc() - receipt.occurred_at).abs() < time::Duration::minutes(5));

    // The event is not visible from the other realm.
    let mut tx = begin_realm_tx(&app, ADMIN).await.unwrap();
    assert_eq!(count_audit_event(&mut tx, receipt.event_id).await, 0);
    drop(tx);

    // The realm cannot be chosen by the caller, and the event cannot be written without one.
    let mut conn = app.acquire().await.unwrap();
    let without_realm = append_audit_event(&mut conn, &audit_event("test.no_realm", None)).await;
    assert!(matches!(
        without_realm,
        Err(sso_storage::StorageError::Database(_))
    ));
    drop(conn);
    let mut tx = begin_realm_tx(&app, ADMIN).await.unwrap();
    let forged = sqlx::query(
        "INSERT INTO audit_events (realm_id, auth_method, event_type, outcome) \
         VALUES ('ecosystem', 'passkey', 'test.forged', 'allow')",
    )
    .execute(&mut *tx)
    .await;
    assert_eq!(sqlstate(forged), INSUFFICIENT_PRIVILEGE);
    drop(tx);
    let mut tx = begin_realm_tx(&app, ECOSYSTEM).await.unwrap();
    let backdated = sqlx::query(
        "INSERT INTO audit_events (realm_id, auth_method, event_type, outcome, occurred_at) \
         VALUES ('ecosystem', 'passkey', 'test.backdated', 'allow', now() - interval '1 year')",
    )
    .execute(&mut *tx)
    .await;
    assert_eq!(sqlstate(backdated), INSUFFICIENT_PRIVILEGE);
    drop(tx);

    let mutations = [
        "UPDATE audit_events SET outcome = 'deny' WHERE event_id = $1",
        "DELETE FROM audit_events WHERE event_id = $1",
    ];

    // The application role: no privilege.
    for statement in mutations {
        let mut tx = begin_realm_tx(&app, ECOSYSTEM).await.unwrap();
        let result = sqlx::query(statement)
            .bind(receipt.event_id)
            .execute(&mut *tx)
            .await;
        assert_eq!(sqlstate(result), INSUFFICIENT_PRIVILEGE, "{statement}");
    }
    assert_eq!(
        sqlstate(sqlx::query("TRUNCATE audit_events").execute(&app).await),
        INSUFFICIENT_PRIVILEGE
    );

    // The schema owner / superuser: stopped by the trigger.
    for statement in mutations {
        let mut tx = begin_realm_tx(&admin, ECOSYSTEM).await.unwrap();
        let result = sqlx::query(statement)
            .bind(receipt.event_id)
            .execute(&mut *tx)
            .await;
        assert_eq!(sqlstate(result), AUDIT_IS_APPEND_ONLY, "{statement}");
    }
    assert_eq!(
        sqlstate(sqlx::query("TRUNCATE audit_events").execute(&admin).await),
        AUDIT_IS_APPEND_ONLY
    );

    // The event is still there, unchanged.
    let mut tx = begin_realm_tx(&app, ECOSYSTEM).await.unwrap();
    let (outcome, occurred_at, subject_sub): (String, OffsetDateTime, Option<Uuid>) =
        sqlx::query_as(
            "SELECT outcome, occurred_at, subject_sub FROM audit_events WHERE event_id = $1",
        )
        .bind(receipt.event_id)
        .fetch_one(&mut *tx)
        .await
        .unwrap();
    assert_eq!(
        (outcome.as_str(), occurred_at, subject_sub),
        ("allow", receipt.occurred_at, Some(sub))
    );
}

async fn count_audit_event(conn: &mut PgConnection, event_id: i64) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM audit_events WHERE event_id = $1")
        .bind(event_id)
        .fetch_one(conn)
        .await
        .unwrap()
}

/// SEC-13: effective privileges on `legal_hold_vault`, as PostgreSQL resolves them (direct
/// grants, PUBLIC and inherited roles).
#[tokio::test]
#[cfg_attr(not(live_pg), ignore = "DATABASE_URL is not set")]
async fn legal_hold_vault_has_no_effective_privilege_for_server_roles() {
    bootstrap().await;
    let admin = admin_pool().await;
    let matrix: Vec<(String, String, bool)> = sqlx::query_as(
        "SELECT r, p, has_table_privilege(r, 'legal_hold_vault', p) \
         FROM unnest(ARRAY['rustsso_app', 'rustsso_realm_admin', 'rustsso_legal_hold']) AS r, \
              unnest($1::text[]) AS p",
    )
    .bind(TABLE_PRIVILEGES.map(String::from).to_vec())
    .fetch_all(&admin)
    .await
    .unwrap();
    assert_eq!(matrix.len(), 3 * TABLE_PRIVILEGES.len());
    for (role, privilege, granted) in matrix {
        let expected = role == "rustsso_legal_hold"
            && matches!(privilege.as_str(), "SELECT" | "INSERT" | "DELETE");
        assert_eq!(granted, expected, "{role} / {privilege}");
    }

    // The ACL names the owner and the dedicated role only: no PUBLIC entry (grantee 0).
    let stray_grants: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM pg_class c, aclexplode(c.relacl) acl \
         WHERE c.oid = 'legal_hold_vault'::regclass \
           AND acl.grantee NOT IN (c.relowner, 'rustsso_legal_hold'::regrole)",
    )
    .fetch_one(&admin)
    .await
    .unwrap();
    assert_eq!(stray_grants, 0);

    // The same answer from inside each server role's own session.
    for role in [DbRole::App, DbRole::RealmAdmin] {
        let pool = role_pool(role, 1).await;
        let any: bool = sqlx::query_scalar(
            "SELECT bool_or(has_table_privilege(current_user, 'legal_hold_vault', p)) \
             FROM unnest($1::text[]) AS p",
        )
        .bind(TABLE_PRIVILEGES.map(String::from).to_vec())
        .fetch_one(&pool)
        .await
        .unwrap();
        assert!(
            !any,
            "{} has an effective privilege on legal_hold_vault",
            role.name()
        );
    }
}

/// SEC-13: the isolation invariant of the migration catches routes that a plain table-level
/// check on the two server roles misses: column grants and roles reachable only by SET ROLE.
#[tokio::test]
#[cfg_attr(not(live_pg), ignore = "DATABASE_URL is not set")]
async fn legal_hold_invariant_catches_column_grants_and_set_only_roles() {
    bootstrap().await;
    let admin = admin_pool().await;
    let invariant = "SELECT assert_legal_hold_vault_isolated()";
    sqlx::query(invariant)
        .execute(&admin)
        .await
        .expect("the migrated schema is isolated");

    // What the previous check looked at: table-level privileges of one role.
    let table_level = "SELECT has_table_privilege($1, 'legal_hold_vault', \
                           'SELECT, INSERT, UPDATE, DELETE, TRUNCATE, REFERENCES, TRIGGER')";
    let side_role = format!("rustsso_test_{}", Uuid::now_v7().simple());

    // (name, role whose table-level privileges stay empty, statements that open the route)
    let routes: [(&str, &str, Vec<String>); 7] = [
        (
            "column grant to rustsso_app",
            "rustsso_app",
            vec!["GRANT SELECT (encrypted_record) ON legal_hold_vault TO rustsso_app".into()],
        ),
        (
            "column grant to rustsso_realm_admin",
            "rustsso_realm_admin",
            vec!["GRANT UPDATE (retain_until) ON legal_hold_vault TO rustsso_realm_admin".into()],
        ),
        (
            "column grant to PUBLIC",
            "rustsso_app",
            vec!["GRANT SELECT (sub) ON legal_hold_vault TO PUBLIC".into()],
        ),
        (
            "SET-only membership in rustsso_legal_hold",
            "rustsso_realm_admin",
            vec![
                "GRANT rustsso_legal_hold TO rustsso_realm_admin WITH INHERIT FALSE, SET TRUE"
                    .into(),
            ],
        ),
        (
            "SET-only role holding a column privilege",
            "rustsso_app",
            vec![
                format!("CREATE ROLE {side_role} NOLOGIN"),
                format!("GRANT INSERT (encrypted_record) ON legal_hold_vault TO {side_role}"),
                format!("GRANT {side_role} TO rustsso_app WITH INHERIT FALSE, SET TRUE"),
            ],
        ),
        (
            "SET-only chain ending in rustsso_legal_hold",
            "rustsso_app",
            vec![
                format!("CREATE ROLE {side_role} NOLOGIN"),
                format!("GRANT rustsso_legal_hold TO {side_role} WITH INHERIT FALSE, SET TRUE"),
                format!("GRANT {side_role} TO rustsso_app WITH INHERIT FALSE, SET TRUE"),
            ],
        ),
        (
            "SET-only role with BYPASSRLS",
            "rustsso_app",
            vec![
                format!("CREATE ROLE {side_role} NOLOGIN BYPASSRLS"),
                format!("GRANT {side_role} TO rustsso_app WITH INHERIT FALSE, SET TRUE"),
            ],
        ),
    ];

    for (name, role, statements) in routes {
        // Each route is opened inside a transaction that is rolled back.
        let mut tx = admin.begin().await.unwrap();
        for statement in statements {
            sqlx::query(AssertSqlSafe(statement))
                .execute(&mut *tx)
                .await
                .unwrap();
        }
        let seen_by_table_check: bool = sqlx::query_scalar(table_level)
            .bind(role)
            .fetch_one(&mut *tx)
            .await
            .unwrap();
        assert!(
            !seen_by_table_check,
            "{name}: expected a route the table-level check misses"
        );
        let verdict = sqlx::query(invariant).execute(&mut *tx).await;
        assert_eq!(sqlstate(verdict), LEGAL_HOLD_NOT_ISOLATED, "{name}");
        tx.rollback().await.unwrap();
    }

    // An inherited membership is caught as well, and nothing above was left behind.
    let mut tx = admin.begin().await.unwrap();
    sqlx::query("GRANT rustsso_legal_hold TO rustsso_app")
        .execute(&mut *tx)
        .await
        .unwrap();
    let verdict = sqlx::query(invariant).execute(&mut *tx).await;
    assert_eq!(sqlstate(verdict), LEGAL_HOLD_NOT_ISOLATED);
    tx.rollback().await.unwrap();
    sqlx::query(invariant)
        .execute(&admin)
        .await
        .expect("isolation holds after the rollbacks");
}

/// SEC-13: the server roles are denied on `legal_hold_vault`; the dedicated role works.
#[tokio::test]
#[cfg_attr(not(live_pg), ignore = "DATABASE_URL is not set")]
async fn legal_hold_vault_is_reserved_for_its_role() {
    let legal_hold = role_pool(DbRole::LegalHold, 1).await;
    let hold_id = Uuid::now_v7();
    let insert = "INSERT INTO legal_hold_vault \
                      (hold_id, sub, jurisdiction, legal_basis, encrypted_record, retain_until) \
                  VALUES ($1, $2, 'KR', 'ecommerce_5y', $3, now() + interval '5 years')";

    let written = sqlx::query(insert)
        .bind(hold_id)
        .bind(Uuid::now_v7())
        .bind(vec![0x42_u8; 64])
        .execute(&legal_hold)
        .await
        .unwrap();
    assert_eq!(written.rows_affected(), 1);
    let held: i64 = sqlx::query_scalar("SELECT count(*) FROM legal_hold_vault WHERE hold_id = $1")
        .bind(hold_id)
        .fetch_one(&legal_hold)
        .await
        .unwrap();
    assert_eq!(held, 1);

    // Both server roles, with and without a realm context.
    for role in [DbRole::App, DbRole::RealmAdmin] {
        let pool = role_pool(role, 2).await;
        for statement in [
            "SELECT count(*) FROM legal_hold_vault",
            "TRUNCATE legal_hold_vault",
        ] {
            let result = sqlx::query(statement).execute(&pool).await;
            assert_eq!(
                sqlstate(result),
                INSUFFICIENT_PRIVILEGE,
                "{}: {statement}",
                role.name()
            );
        }
        for statement in [
            "SELECT hold_id FROM legal_hold_vault WHERE hold_id = $1",
            "UPDATE legal_hold_vault SET retain_until = now() WHERE hold_id = $1",
            "DELETE FROM legal_hold_vault WHERE hold_id = $1",
        ] {
            let mut tx = begin_realm_tx(&pool, ECOSYSTEM).await.unwrap();
            let result = sqlx::query(statement).bind(hold_id).execute(&mut *tx).await;
            assert_eq!(
                sqlstate(result),
                INSUFFICIENT_PRIVILEGE,
                "{}: {statement}",
                role.name()
            );
        }
        let mut tx = begin_realm_tx(&pool, ECOSYSTEM).await.unwrap();
        let result = sqlx::query(insert)
            .bind(Uuid::now_v7())
            .bind(Uuid::now_v7())
            .bind(vec![0x42_u8; 64])
            .execute(&mut *tx)
            .await;
        assert_eq!(sqlstate(result), INSUFFICIENT_PRIVILEGE, "{}", role.name());
    }

    // The legal-hold role in turn cannot read application data or rewrite a record.
    for statement in [
        "SELECT count(*) FROM subjects",
        "SELECT count(*) FROM pii_vault",
        "SELECT count(*) FROM audit_events",
        "UPDATE legal_hold_vault SET retain_until = now() + interval '1 day'",
    ] {
        let result = sqlx::query(statement).execute(&legal_hold).await;
        assert_eq!(sqlstate(result), INSUFFICIENT_PRIVILEGE, "{statement}");
    }

    // Purge at expiry is the dedicated role's job.
    let purged = sqlx::query("DELETE FROM legal_hold_vault WHERE hold_id = $1")
        .bind(hold_id)
        .execute(&legal_hold)
        .await
        .unwrap();
    assert_eq!(purged.rows_affected(), 1);
}

/// SEC-13: after crypto-shredding the wrapped key is gone for good.
#[tokio::test]
#[cfg_attr(not(live_pg), ignore = "DATABASE_URL is not set")]
async fn shredded_pii_key_cannot_be_recovered() {
    let app = app_pool().await;
    let admin = admin_pool().await;
    let sub = seed_subject(&app, ECOSYSTEM).await;
    let bystander = seed_subject(&app, ECOSYSTEM).await;

    // Another realm cannot shred it.
    let mut tx = begin_realm_tx(&app, ADMIN).await.unwrap();
    assert_eq!(
        shred_pii_key(&mut tx, sub).await.unwrap(),
        ShredOutcome::KeyNotFound
    );
    tx.commit().await.unwrap();

    let mut tx = begin_realm_tx(&app, ECOSYSTEM).await.unwrap();
    assert_eq!(
        shred_pii_key(&mut tx, sub).await.unwrap(),
        ShredOutcome::Shredded
    );
    append_audit_event(&mut tx, &audit_event("subject.pii_shredded", Some(sub)))
        .await
        .unwrap();
    tx.commit().await.unwrap();

    let mut tx = begin_realm_tx(&app, ECOSYSTEM).await.unwrap();
    assert_eq!(
        shred_pii_key(&mut tx, sub).await.unwrap(),
        ShredOutcome::AlreadyShredded
    );
    assert_eq!(
        shred_pii_key(&mut tx, Uuid::now_v7()).await.unwrap(),
        ShredOutcome::KeyNotFound
    );
    let key_state = "SELECT octet_length(wrapped_dek), shredded_at IS NOT NULL \
                     FROM pii_encryption_keys WHERE sub = $1";
    let shredded: (i32, bool) = sqlx::query_as(key_state)
        .bind(sub)
        .fetch_one(&mut *tx)
        .await
        .unwrap();
    assert_eq!(shredded, (0, true), "no key material may remain");
    let untouched: (i32, bool) = sqlx::query_as(key_state)
        .bind(bystander)
        .fetch_one(&mut *tx)
        .await
        .unwrap();
    assert_eq!(
        untouched,
        (40, false),
        "only the requested subject is shredded"
    );
    // The ciphertext is still stored; it just has no key any more.
    assert_eq!(count_by_sub(&mut tx, "pii_vault", sub).await, 1);
    tx.commit().await.unwrap();

    // Neither the application role nor the schema owner can put a key back.
    let restore =
        "UPDATE pii_encryption_keys SET wrapped_dek = $2, shredded_at = NULL WHERE sub = $1";
    for pool in [&app, &admin] {
        let mut tx = begin_realm_tx(pool, ECOSYSTEM).await.unwrap();
        let result = sqlx::query(restore)
            .bind(sub)
            .bind(vec![1_u8; 40])
            .execute(&mut *tx)
            .await;
        assert_eq!(sqlstate(result), SHRED_IS_FINAL);
    }
    let delete = "DELETE FROM pii_encryption_keys WHERE sub = $1";
    let mut tx = begin_realm_tx(&app, ECOSYSTEM).await.unwrap();
    let result = sqlx::query(delete).bind(sub).execute(&mut *tx).await;
    assert_eq!(sqlstate(result), INSUFFICIENT_PRIVILEGE);
    drop(tx);
    let mut tx = begin_realm_tx(&admin, ECOSYSTEM).await.unwrap();
    let result = sqlx::query(delete).bind(sub).execute(&mut *tx).await;
    assert_eq!(sqlstate(result), SHRED_IS_FINAL);
}

/// Migration 0005: a TOTP enrolment is visible and writable in its own realm only, by the
/// request-handling role only, and holds ciphertext of the expected shape or none.
#[tokio::test]
#[cfg_attr(not(live_pg), ignore = "DATABASE_URL is not set")]
#[expect(clippy::too_many_lines, reason = "one setup, many refusals")]
async fn totp_enrollments_are_isolated() {
    const CHECK_VIOLATION: &str = "23514";
    const INSERT: &str = "INSERT INTO totp_enrollments \
             (id, realm_id, subject_id, status, secret_ciphertext, secret_nonce, key_id, \
              issuer, account_label) \
         VALUES ($1, $2, $3, 'pending', $4, $5, 'k1', 'rustsso', 'user')";
    let app = app_pool().await;
    let insert = |realm: &'static str, sub: Uuid, ciphertext: usize, nonce: usize| {
        sqlx::query(INSERT)
            .bind(Uuid::now_v7())
            .bind(realm)
            .bind(sub)
            .bind(vec![0xC5_u8; ciphertext])
            .bind(vec![0x01_u8; nonce])
    };
    let admin_sub = seed_subject(&app, ADMIN).await;
    let ecosystem_sub = seed_subject(&app, ECOSYSTEM).await;
    for (realm, sub) in [(ADMIN, admin_sub), (ECOSYSTEM, ecosystem_sub)] {
        let mut tx = begin_realm_tx(&app, realm).await.unwrap();
        insert(realm, sub, 36, 12).execute(&mut *tx).await.unwrap();
        tx.commit().await.unwrap();
    }
    let count = "SELECT count(*) FROM totp_enrollments WHERE subject_id = $1";

    for (realm, own, foreign_realm, foreign) in [
        (ADMIN, admin_sub, ECOSYSTEM, ecosystem_sub),
        (ECOSYSTEM, ecosystem_sub, ADMIN, admin_sub),
    ] {
        let mut tx = begin_realm_tx(&app, realm).await.unwrap();
        for (sub, visible) in [(own, 1_i64), (foreign, 0)] {
            let seen: i64 = sqlx::query_scalar(count)
                .bind(sub)
                .fetch_one(&mut *tx)
                .await
                .unwrap();
            assert_eq!(seen, visible, "{realm}");
        }
        let touched =
            sqlx::query("UPDATE totp_enrollments SET failed_attempts = 1 WHERE subject_id = $1")
                .bind(foreign)
                .execute(&mut *tx)
                .await
                .unwrap();
        assert_eq!(touched.rows_affected(), 0, "{realm}");
        // A row for the other realm, a second row for the same subject, a subject of the
        // other realm, a row moved to the other realm, and a deletion: all refused.
        let moved = sqlx::query("UPDATE totp_enrollments SET realm_id = $2 WHERE subject_id = $1")
            .bind(own)
            .bind(foreign_realm);
        let delete = sqlx::query("DELETE FROM totp_enrollments WHERE subject_id = $1").bind(own);
        for (statement, expected) in [
            (
                insert(foreign_realm, foreign, 36, 12),
                INSUFFICIENT_PRIVILEGE,
            ),
            (insert(realm, own, 36, 12), "23505"),
            (insert(realm, foreign, 36, 12), "23503"),
            (moved, INSUFFICIENT_PRIVILEGE),
            (delete, INSUFFICIENT_PRIVILEGE),
        ] {
            sqlx::query("SAVEPOINT refused")
                .execute(&mut *tx)
                .await
                .unwrap();
            assert_eq!(
                sqlstate(statement.execute(&mut *tx).await),
                expected,
                "{realm}"
            );
            sqlx::query("ROLLBACK TO refused")
                .execute(&mut *tx)
                .await
                .unwrap();
        }
    }

    // Without a realm context the table is empty.
    let seen: i64 = sqlx::query_scalar("SELECT count(*) FROM totp_enrollments")
        .fetch_one(&app)
        .await
        .unwrap();
    assert_eq!(seen, 0);

    // Neither a plaintext-sized secret nor a short nonce is storable, an active row needs a
    // spent step, and a disabled row keeps no ciphertext.
    let fresh = seed_subject(&app, ECOSYSTEM).await;
    let mut tx = begin_realm_tx(&app, ECOSYSTEM).await.unwrap();
    let activate =
        "UPDATE totp_enrollments SET status = 'active', confirmed_at = now() WHERE subject_id = $1";
    let disable = "UPDATE totp_enrollments SET status = 'disabled', disabled_at = now() WHERE subject_id = $1";
    for statement in [
        insert(ECOSYSTEM, fresh, 20, 12),
        insert(ECOSYSTEM, fresh, 36, 8),
        sqlx::query(activate).bind(ecosystem_sub),
        sqlx::query(disable).bind(ecosystem_sub),
    ] {
        sqlx::query("SAVEPOINT refused")
            .execute(&mut *tx)
            .await
            .unwrap();
        assert_eq!(sqlstate(statement.execute(&mut *tx).await), CHECK_VIOLATION);
        sqlx::query("ROLLBACK TO refused")
            .execute(&mut *tx)
            .await
            .unwrap();
    }
    drop(tx);

    // The other server roles have no privilege on the table at all.
    for role in [DbRole::RealmAdmin, DbRole::LegalHold] {
        let pool = role_pool(role, 1).await;
        let mut tx = begin_realm_tx(&pool, ECOSYSTEM).await.unwrap();
        let read = sqlx::query(count)
            .bind(ecosystem_sub)
            .execute(&mut *tx)
            .await;
        assert_eq!(sqlstate(read), INSUFFICIENT_PRIVILEGE, "{}", role.name());
    }
}

/// Migration 0006: a portal session and a sign-up invitation are visible and writable in
/// their own realm only, by the request-handling role only, which can delete neither.
#[tokio::test]
#[cfg_attr(not(live_pg), ignore = "DATABASE_URL is not set")]
async fn portal_sessions_and_invites_are_isolated() {
    const TABLES: [&str; 2] = ["user_portal_sessions", "realm_signup_invites"];
    const SESSION: &str = "INSERT INTO user_portal_sessions \
             (realm_id, subject_id, token_hash, csrf_token_hash, state, session_version, \
              uv_verified_at, expires_at) \
         VALUES ($1, $2, $3, $3, 'active', 1, now(), now() + interval '1 hour')";
    const INVITE: &str = "INSERT INTO realm_signup_invites (realm_id, code_hash, expires_at) \
         VALUES ($1, $2, now() + interval '1 hour')";
    let app = app_pool().await;
    let hash = || [Uuid::now_v7().into_bytes(), Uuid::now_v7().into_bytes()].concat();
    let session = |realm: &'static str, sub: Uuid| {
        let insert = sqlx::query(SESSION).bind(realm).bind(sub);
        insert.bind(hash())
    };
    let invite = |realm: &'static str| sqlx::query(INVITE).bind(realm).bind(hash());
    let admin_sub = seed_subject(&app, ADMIN).await;
    let ecosystem_sub = seed_subject(&app, ECOSYSTEM).await;
    for (realm, sub) in [(ADMIN, admin_sub), (ECOSYSTEM, ecosystem_sub)] {
        let mut tx = begin_realm_tx(&app, realm).await.unwrap();
        session(realm, sub).execute(&mut *tx).await.unwrap();
        invite(realm).execute(&mut *tx).await.unwrap();
        tx.commit().await.unwrap();
    }

    for (realm, foreign_realm, foreign) in [
        (ADMIN, ECOSYSTEM, ecosystem_sub),
        (ECOSYSTEM, ADMIN, admin_sub),
    ] {
        let mut tx = begin_realm_tx(&app, realm).await.unwrap();
        for table in TABLES {
            let count =
                format!("SELECT count(*), count(*) FILTER (WHERE realm_id <> $1) FROM {table}");
            let (own, other): (i64, i64) = sqlx::query_as(AssertSqlSafe(count))
                .bind(realm)
                .fetch_one(&mut *tx)
                .await
                .unwrap();
            assert!(
                own >= 1 && other == 0,
                "{table} seen from {realm}: {own}, {other}"
            );
        }
        // A row for the other realm, a session of the other realm's subject, a row moved to
        // the other realm, a revocation without its time, an invitation spent past its
        // uses, and a deletion: all refused.
        let moved = |table: &str| {
            let update = format!("UPDATE {table} SET realm_id = $1");
            sqlx::query(AssertSqlSafe(update)).bind(foreign_realm)
        };
        for (statement, expected) in [
            (session(foreign_realm, foreign), INSUFFICIENT_PRIVILEGE),
            (invite(foreign_realm), INSUFFICIENT_PRIVILEGE),
            (session(realm, foreign), "23503"),
            (moved(TABLES[0]), INSUFFICIENT_PRIVILEGE),
            (moved(TABLES[1]), INSUFFICIENT_PRIVILEGE),
            (
                sqlx::query("UPDATE user_portal_sessions SET state = 'revoked'"),
                "23514",
            ),
            (
                sqlx::query("UPDATE realm_signup_invites SET use_count = 2"),
                "23514",
            ),
            (
                sqlx::query("DELETE FROM user_portal_sessions"),
                INSUFFICIENT_PRIVILEGE,
            ),
            (
                sqlx::query("DELETE FROM realm_signup_invites"),
                INSUFFICIENT_PRIVILEGE,
            ),
        ] {
            sqlx::query("SAVEPOINT refused")
                .execute(&mut *tx)
                .await
                .unwrap();
            assert_eq!(
                sqlstate(statement.execute(&mut *tx).await),
                expected,
                "{realm}"
            );
            sqlx::query("ROLLBACK TO refused")
                .execute(&mut *tx)
                .await
                .unwrap();
        }
    }

    // Without a realm context both tables are empty, and the other server roles hold no
    // privilege on either.
    for table in TABLES {
        let count =
            || sqlx::query_scalar::<_, i64>(AssertSqlSafe(format!("SELECT count(*) FROM {table}")));
        assert_eq!(count().fetch_one(&app).await.unwrap(), 0, "{table}");
        for role in [DbRole::RealmAdmin, DbRole::LegalHold] {
            let pool = role_pool(role, 1).await;
            let mut tx = begin_realm_tx(&pool, ECOSYSTEM).await.unwrap();
            let read = count().fetch_one(&mut *tx).await;
            assert_eq!(
                sqlstate(read),
                INSUFFICIENT_PRIVILEGE,
                "{table} {}",
                role.name()
            );
        }
    }
}
