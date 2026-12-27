//! Static checks of the SQL migrations. They need no database and always run.

use sso_storage::MIGRATOR;

const INIT: &str = include_str!("../../../migrations/0001_init_schema.sql");
const RLS: &str = include_str!("../../../migrations/0002_forced_rls_and_audit_worm.sql");
const TOTP: &str = include_str!("../../../migrations/0005_totp_mfa.sql");
const PORTAL: &str = include_str!("../../../migrations/0006_user_portal_sessions.sql");
const ENTERPRISE: &str = include_str!("../../../migrations/0007_v12_v13_enterprise.sql");
const APPLY: &str = include_str!("../../../deploy/apply-migrations.sh");

const ALL_TABLES: [&str; 25] = [
    "realms",
    "subjects",
    "identities",
    "verification_claims",
    "consent_records",
    "pii_encryption_keys",
    "pii_vault",
    "legal_hold_vault",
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
    "reconcile_snapshots",
];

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

/// `tenant_id` is NOT NULL: a row is reachable only with the matching tenant context.
const TENANT_REQUIRED: [&str; 3] = ["tenants", "tenant_memberships", "federated_idps"];
/// `tenant_id` is nullable: a row without a tenant is a realm-level row.
const TENANT_OPTIONAL: [&str; 2] = ["legacy_api_keys", "audit_events"];

const REQUIRED_TENANT_PREDICATE: &str = "AND (tenant_id = app_tenant_id() OR app_all_tenants())";
const REALM_LEVEL_ROW_PREDICATE: &str = "OR (tenant_id IS NULL AND app_tenant_id() IS NULL)";

/// SQL without `--` comments, so that prose cannot satisfy or trip a check.
fn code(sql: &str) -> String {
    sql.lines()
        .map(|line| line.split("--").next().unwrap_or(""))
        .collect::<Vec<_>>()
        .join("\n")
}

/// The statement that starts with `head`, up to its terminating semicolon.
fn statement<'a>(sql: &'a str, head: &str) -> &'a str {
    let start = sql
        .find(head)
        .unwrap_or_else(|| panic!("missing statement: {head}"));
    let end = sql[start..].find(';').expect("unterminated statement");
    &sql[start..start + end]
}

#[test]
fn migrator_embeds_migrations_in_order() {
    let versions: Vec<i64> = MIGRATOR.iter().map(|migration| migration.version).collect();
    assert_eq!(versions, [1, 2, 3, 4, 5, 6, 7]);
}

#[test]
fn every_table_is_created_exactly_once() {
    let sql = code(INIT);
    for table in ALL_TABLES {
        assert_eq!(
            sql.matches(&format!("CREATE TABLE {table} (")).count(),
            1,
            "{table}"
        );
    }
    assert_eq!(sql.matches("CREATE TABLE ").count(), ALL_TABLES.len());
}

#[test]
fn every_point_in_time_is_timestamptz() {
    let sql = code(INIT);
    let mut timestamptz_columns = 0;
    for line in sql.lines() {
        let mut words = line.split_whitespace();
        let (Some(column), Some(column_type)) = (words.next(), words.next()) else {
            continue;
        };
        let column_type = column_type.trim_end_matches(',');
        assert!(
            !matches!(column_type, "TIMESTAMP" | "DATE" | "TIME" | "TIMETZ"),
            "column `{column}` is {column_type}, not TIMESTAMPTZ"
        );
        if column.ends_with("_at") || column.ends_with("_until") || column.ends_with("_after") {
            assert_eq!(column_type, "TIMESTAMPTZ", "column `{column}`");
        }
        timestamptz_columns += usize::from(column_type == "TIMESTAMPTZ");
    }
    assert!(
        timestamptz_columns >= 40,
        "only {timestamptz_columns} TIMESTAMPTZ columns found"
    );
}

#[test]
fn realm_scoped_children_reference_their_parent_within_the_realm() {
    let sql = code(INIT);
    for table in RLS_TABLES {
        let body = statement(&sql, &format!("CREATE TABLE {table} ("));
        assert!(body.contains("realm_id"), "{table} has no realm_id");
        let has_subject = body
            .lines()
            .any(|line| matches!(line.split_whitespace().next(), Some("sub" | "owner_sub")));
        if table != "subjects" && has_subject {
            assert!(
                body.contains("REFERENCES subjects (realm_id, sub)"),
                "{table} can reference a subject of another realm"
            );
        }
    }
    for table in ["tenant_memberships", "federated_idps", "legacy_api_keys"] {
        let body = statement(&sql, &format!("CREATE TABLE {table} ("));
        assert!(
            body.contains("REFERENCES tenants (realm_id, tenant_id)"),
            "{table}"
        );
    }
    let impersonation = statement(&sql, "CREATE TABLE impersonation_sessions (");
    assert!(impersonation.contains("(realm_id, actor_sub) REFERENCES subjects (realm_id, sub)"));
    assert!(
        impersonation.contains("(target_realm_id, target_sub) REFERENCES subjects (realm_id, sub)")
    );
    let api_keys = statement(&sql, "CREATE TABLE legacy_api_keys (");
    for parent in [
        "(realm_id, client_id) REFERENCES clients (realm_id, client_id)",
        "(realm_id, mapped_sub) REFERENCES subjects (realm_id, sub)",
        "(realm_id, mapped_nhi_id) REFERENCES nhi_principals (realm_id, nhi_id)",
    ] {
        assert!(api_keys.contains(parent), "{parent}");
    }
    // Every table that stays outside row-level security is accounted for.
    let unprotected: Vec<&str> = ALL_TABLES
        .into_iter()
        .filter(|table| !RLS_TABLES.contains(table))
        .collect();
    assert_eq!(
        unprotected,
        ["realms", "legal_hold_vault", "reconcile_snapshots"]
    );
}

#[test]
fn row_level_security_is_enabled_and_forced_with_a_fail_closed_policy() {
    let sql = code(RLS);
    for table in RLS_TABLES {
        assert!(
            sql.contains(&format!("ALTER TABLE {table} ENABLE ROW LEVEL SECURITY;")),
            "{table}"
        );
        assert!(
            sql.contains(&format!("ALTER TABLE {table} FORCE ROW LEVEL SECURITY;")),
            "{table}"
        );

        let tenant_scoped = TENANT_REQUIRED.contains(&table) || TENANT_OPTIONAL.contains(&table);
        let policy_name = if tenant_scoped {
            "realm_tenant_isolation"
        } else {
            "realm_isolation"
        };
        let policy = statement(&sql, &format!("CREATE POLICY {policy_name} ON {table}\n"));
        // No FOR / TO clause: the policy covers every command and every role.
        assert!(
            !policy.contains(" FOR ") && !policy.contains(" TO "),
            "{table}"
        );
        let predicates = policy.matches("realm_id = app_realm_id()").count();
        assert_eq!(
            predicates, 2,
            "{table}: USING and WITH CHECK must both pin the realm"
        );
        assert!(
            policy.contains("USING (") && policy.contains("WITH CHECK ("),
            "{table}"
        );

        // Tenant predicates appear in both USING and WITH CHECK, or not at all.
        let required = policy.matches(REQUIRED_TENANT_PREDICATE).count();
        let realm_level = policy.matches(REALM_LEVEL_ROW_PREDICATE).count();
        let all_tenants = policy.matches("app_all_tenants()").count();
        let expected = if TENANT_REQUIRED.contains(&table) {
            (2, 0, 2)
        } else if TENANT_OPTIONAL.contains(&table) {
            (0, 2, 2)
        } else {
            (0, 0, 0)
        };
        assert_eq!((required, realm_level, all_tenants), expected, "{table}");
        assert_eq!(
            policy.matches("tenant_id = app_tenant_id()").count(),
            all_tenants,
            "{table}"
        );
    }
    assert_eq!(
        sql.matches("ENABLE ROW LEVEL SECURITY").count(),
        RLS_TABLES.len()
    );
    assert_eq!(
        sql.matches("FORCE ROW LEVEL SECURITY").count(),
        RLS_TABLES.len()
    );
    assert!(!sql.contains("NO FORCE") && !sql.contains("DISABLE ROW LEVEL SECURITY"));
    // Roles are only ever created restricted, and never altered afterwards.
    assert!(sql.contains("NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS"));
    assert_eq!(sql.matches("CREATE ROLE").count(), 1);
    assert!(!sql.contains("ALTER ROLE"));

    // The only additional policy lets the target realm read an impersonation session.
    assert_eq!(sql.matches("CREATE POLICY ").count(), RLS_TABLES.len() + 1);
    let target_read = statement(
        &sql,
        "CREATE POLICY target_realm_read ON impersonation_sessions",
    );
    assert!(target_read.contains("FOR SELECT") && !target_read.contains("WITH CHECK"));
    assert!(target_read.contains("USING (target_realm_id = app_realm_id())"));

    // Unset and empty settings both collapse to NULL, which matches no row.
    assert!(sql.contains("RETURN NULLIF(current_setting('app.realm_id', true), '');"));
    assert!(sql.contains("RETURN NULLIF(current_setting('app.tenant_id', true), '')::UUID;"));
}

#[test]
fn all_tenant_scope_is_bound_to_role_membership() {
    let sql = code(RLS);
    let scope = statement(&sql, "CREATE FUNCTION app_all_tenants()");
    assert!(scope.contains("RETURN pg_has_role(current_user, 'rustsso_realm_admin', 'MEMBER')\n"));
    assert!(scope.contains("AND NULLIF(current_setting('app.tenant_id', true), '') IS NULL"));
    assert!(scope.contains("= 'all'"));
    // Role membership is never handed out by the migrations, and nothing runs as its definer.
    assert!(!sql.contains("GRANT rustsso_") && !sql.contains("SECURITY DEFINER"));
    assert!(sql.contains("rustsso_app must not be a member of rustsso_realm_admin"));
}

#[test]
fn audit_log_is_append_only() {
    let sql = code(RLS);
    let row_trigger = statement(&sql, "CREATE TRIGGER audit_events_worm_row");
    assert!(row_trigger.contains("BEFORE UPDATE OR DELETE ON audit_events"));
    assert!(row_trigger.contains("FOR EACH ROW EXECUTE FUNCTION audit_events_reject_mutation()"));
    let truncate_trigger = statement(&sql, "CREATE TRIGGER audit_events_worm_truncate");
    assert!(truncate_trigger.contains("BEFORE TRUNCATE ON audit_events"));

    for grant in sql
        .split(';')
        .filter(|s| s.contains("GRANT") && s.contains("audit_events"))
    {
        assert!(
            !grant.contains("UPDATE") && !grant.contains("DELETE") && !grant.contains("TRUNCATE"),
            "audit_events must not be mutable: {grant}"
        );
    }
}

#[test]
fn legal_hold_vault_is_granted_to_the_dedicated_role_only() {
    let sql = code(RLS);
    let grants: Vec<&str> = sql
        .split(';')
        .filter(|s| s.contains("GRANT") && s.contains("legal_hold_vault"))
        .collect();
    assert_eq!(grants.len(), 1);
    assert!(
        grants[0]
            .trim()
            .ends_with("ON legal_hold_vault TO rustsso_legal_hold"),
        "{}",
        grants[0]
    );
    assert!(!sql.contains("ALL TABLES IN SCHEMA public TO"));
    assert!(!sql.contains("ALTER DEFAULT PRIVILEGES"));
    assert!(sql.contains("REVOKE ALL ON TABLE legal_hold_vault FROM PUBLIC;"));

    // The migration defines the isolation invariant and refuses to finish if it does not hold.
    let start = sql
        .find("CREATE FUNCTION assert_legal_hold_vault_isolated()")
        .expect("invariant");
    let gate = &sql[start..];
    assert!(
        gate.trim_end()
            .ends_with("SELECT assert_legal_hold_vault_isolated();")
    );
    assert!(gate.contains("ARRAY['rustsso_app', 'rustsso_realm_admin']"));
    // Every role reachable by inheritance or by SET ROLE is inspected ...
    assert!(gate.contains("pg_has_role(server_role, r.oid, 'USAGE')"));
    assert!(gate.contains("pg_has_role(server_role, r.oid, 'SET')"));
    // ... for SUPERUSER / BYPASSRLS, table privileges and column privileges.
    assert!(gate.contains("IF reachable.rolsuper OR reachable.rolbypassrls THEN"));
    assert!(gate.contains("'SELECT, INSERT, UPDATE, DELETE, TRUNCATE, REFERENCES, TRIGGER'"));
    assert!(gate.contains("has_column_privilege("));
    assert!(gate.contains("'SELECT, INSERT, UPDATE, REFERENCES'"));
    assert!(gate.contains("NOT a.attisdropped"));
    assert_eq!(gate.matches("USING ERRCODE = 'LHACL'").count(), 3);
    assert!(!gate.contains("SECURITY DEFINER"));
}

#[test]
fn totp_enrollments_are_realm_scoped_encrypted_and_least_privilege() {
    let sql = code(TOTP);
    assert_eq!(sql.matches("CREATE TABLE ").count(), 1);
    let table = statement(&sql, "CREATE TABLE totp_enrollments (");
    assert!(
        table.contains("FOREIGN KEY (realm_id, subject_id) REFERENCES subjects (realm_id, sub)")
    );
    assert!(table.contains("UNIQUE (realm_id, subject_id)"));
    assert!(table.contains("CHECK (status IN ('pending', 'active', 'disabled'))"));
    assert!(table.contains("CHECK (digits = 6)") && table.contains("CHECK (period_sec = 30)"));
    // Ciphertext and nonce only: no column could hold the 20-byte secret itself.
    assert!(table.contains("CASE WHEN status = 'disabled' THEN (0, 0) ELSE (36, 12) END"));
    let bytea: Vec<&str> = table
        .lines()
        .filter(|line| line.contains("BYTEA"))
        .collect();
    assert_eq!(bytea.len(), 2, "{bytea:?}");
    assert!(bytea[0].contains("secret_ciphertext") && bytea[1].contains("secret_nonce"));

    assert!(sql.contains("ALTER TABLE totp_enrollments ENABLE ROW LEVEL SECURITY;"));
    assert!(sql.contains("ALTER TABLE totp_enrollments FORCE ROW LEVEL SECURITY;"));
    assert_eq!(sql.matches("CREATE POLICY ").count(), 1);
    let policy = statement(&sql, "CREATE POLICY realm_isolation ON totp_enrollments\n");
    assert!(!policy.contains(" FOR ") && !policy.contains(" TO "));
    assert_eq!(policy.matches("realm_id = app_realm_id()").count(), 2);
    assert!(policy.contains("USING (") && policy.contains("WITH CHECK ("));

    // One grant, to the request-handling role, without DELETE; everything else is revoked.
    assert!(sql.contains(
        "REVOKE ALL ON totp_enrollments FROM PUBLIC, rustsso_app, rustsso_realm_admin, rustsso_legal_hold;"
    ));
    let grants: Vec<&str> = sql.split(';').filter(|s| s.contains("GRANT")).collect();
    assert_eq!(grants.len(), 1);
    assert_eq!(
        grants[0].trim(),
        "GRANT SELECT, INSERT, UPDATE ON totp_enrollments TO rustsso_app"
    );
    assert!(!sql.contains("SECURITY DEFINER") && !sql.contains("ALTER DEFAULT PRIVILEGES"));
    // Additive: nothing that exists is altered or dropped.
    assert!(!sql.contains("DROP ") && sql.matches("ALTER TABLE ").count() == 2);
}

#[test]
fn portal_sessions_and_invites_are_realm_scoped_hashed_and_least_privilege() {
    let sql = code(PORTAL);
    assert_eq!(sql.matches("CREATE TABLE ").count(), 2);
    let sessions = statement(&sql, "CREATE TABLE user_portal_sessions (");
    let invites = statement(&sql, "CREATE TABLE realm_signup_invites (");
    // Digests only: every BYTEA column is exactly a SHA-256, and no column holds a token.
    for (table, digests) in [(&sessions, 2), (&invites, 1)] {
        let bytea: Vec<&str> = table.lines().filter(|l| l.contains("BYTEA")).collect();
        assert_eq!(bytea.len(), digests, "{bytea:?}");
        assert!(
            bytea
                .iter()
                .all(|l| l.contains("_hash") && l.contains(") = 32)"))
        );
        assert!(table.contains("REFERENCES realms (realm_id) ON DELETE CASCADE"));
    }
    assert!(sessions.contains("token_hash          BYTEA NOT NULL UNIQUE"));
    assert!(sessions.contains("CHECK (state IN ('mfa_pending', 'active', 'revoked'))"));
    assert!(sessions.contains(
        "FOREIGN KEY (realm_id, subject_id) REFERENCES subjects (realm_id, sub) ON DELETE CASCADE"
    ));
    assert!(sessions.contains("CHECK ((state = 'revoked') = (revoked_at IS NOT NULL))"));
    assert!(sessions.contains("CHECK (char_length(user_agent_summary) <= 128)"));
    assert!(invites.contains("code_hash      BYTEA NOT NULL UNIQUE"));
    assert!(invites.contains("CHECK (max_uses > 0)"));
    assert!(invites.contains("CHECK (use_count >= 0 AND use_count <= max_uses)"));

    assert_eq!(sql.matches("CREATE POLICY ").count(), 2);
    for table in ["user_portal_sessions", "realm_signup_invites"] {
        assert!(sql.contains(&format!("ALTER TABLE {table} ENABLE ROW LEVEL SECURITY;")));
        assert!(sql.contains(&format!("ALTER TABLE {table} FORCE ROW LEVEL SECURITY;")));
        let policy = statement(&sql, &format!("CREATE POLICY realm_isolation ON {table}\n"));
        assert!(!policy.contains(" FOR ") && !policy.contains(" TO "));
        assert_eq!(policy.matches("realm_id = app_realm_id()").count(), 2);
        assert!(policy.contains("USING (") && policy.contains("WITH CHECK ("));
        assert!(sql.contains(&format!(
            "REVOKE ALL ON {table} FROM PUBLIC, rustsso_app, rustsso_realm_admin, rustsso_legal_hold;"
        )));
    }
    // Two grants, to the request-handling role, without DELETE.
    let grants: Vec<&str> = sql
        .split(';')
        .filter(|s| s.contains("GRANT"))
        .map(str::trim)
        .collect();
    assert_eq!(
        grants,
        [
            "GRANT SELECT, INSERT, UPDATE ON user_portal_sessions TO rustsso_app",
            "GRANT SELECT, INSERT, UPDATE ON realm_signup_invites TO rustsso_app",
        ]
    );
    assert!(!sql.contains("SECURITY DEFINER") && !sql.contains("ALTER DEFAULT PRIVILEGES"));
    // Additive: nothing that exists is altered or dropped.
    assert!(!sql.contains("DROP ") && sql.matches("ALTER TABLE ").count() == 4);
}

#[test]
fn enterprise_tables_are_realm_scoped_least_privilege_and_pinned_by_the_deploy_check() {
    const TABLES: &str = "ephemeral_state_entries realm_signing_keys organizations \
    organization_domains organization_memberships scim_groups scim_group_members \
    auth_rate_limit_buckets";
    let tables: Vec<&str> = TABLES.split(' ').collect();
    let sql = code(ENTERPRISE);
    let pinned = APPLY.replace("'\n         '", "");
    for table in &tables {
        let body = statement(&sql, &format!("CREATE TABLE {table} ("));
        assert!(
            !body.contains("subject_id")
                || body.contains("(realm_id, subject_id) REFERENCES subjects (realm_id, sub)"),
            "{table} can reference a subject of another realm"
        );
        // The deployment check names every column of the table, in order.
        let columns: Vec<&str> = body
            .lines()
            .filter(|line| line.starts_with("    ") && !line.starts_with("     "))
            .filter_map(|line| line.split_whitespace().next())
            .filter(|word| word.starts_with(|c: char| c.is_ascii_lowercase()))
            .collect();
        let columns = format!("'{}'", columns.join(" "));
        assert!(pinned.contains(&columns), "{table}: {columns}");

        assert!(sql.contains(&format!(
            "ALTER TABLE {table} ENABLE ROW LEVEL SECURITY, FORCE ROW LEVEL SECURITY;\n\
             CREATE POLICY realm_isolation ON {table}\n    \
             USING (realm_id = app_realm_id()) WITH CHECK (realm_id = app_realm_id());"
        )));
    }
    assert_eq!(sql.matches("CREATE TABLE ").count(), tables.len());
    // The one other policy only takes away: what has not expired cannot be deleted.
    assert_eq!(sql.matches("CREATE POLICY ").count(), tables.len() + 1);
    assert!(sql.contains("AS RESTRICTIVE FOR DELETE\n    USING (expires_at <= now());"));

    let all = tables.join(", ");
    let words = sql.split_whitespace().collect::<Vec<_>>().join(" ");
    let privileges: Vec<&str> = words
        .split("; ")
        .map(|s| s.trim_end_matches(';'))
        .filter(|s| s.starts_with("GRANT") || s.starts_with("REVOKE"))
        .collect();
    let expected = [
        format!(
            "REVOKE ALL ON {all} FROM PUBLIC, rustsso_app, rustsso_realm_admin, rustsso_legal_hold"
        ),
        format!("GRANT SELECT, INSERT, UPDATE ON {all} TO rustsso_app"),
        "GRANT DELETE ON ephemeral_state_entries, organization_domains TO rustsso_app".to_owned(),
    ];
    assert_eq!(privileges, expected);
    // Additive: nothing that exists is altered or dropped.
    assert!(!sql.contains("DROP ") && sql.matches("ALTER TABLE ").count() == tables.len());
}
