#!/usr/bin/env bash
# Brings the rustsso database of the compose stack to the schema `rustsso serve` expects.
# Safe to run again: what is already in place is left alone.
#
#   deploy/apply-migrations.sh          # reads deploy/.env.auth, or $RUSTSSO_ENV_FILE
#
# 1. as the bootstrap superuser: the roles, and the database handed to `rustsso_owner`;
# 2. as `rustsso_owner`: migrations/*.sql, each in one transaction, recorded in
#    `_sqlx_migrations` exactly as `sso_storage::run_migrations` (sqlx) records them, so
#    either can continue where the other stopped; then the `jti` replay store;
# 3. as the superuser: login passwords of `rustsso_app` and `rustsso_realm_admin`;
# 4. a check of the result: migrations, forced row-level security, ownership and grants.
#
# Every statement runs through psql inside the database container, over its local socket.
# No password is put on a command line: the two that are set travel on standard input.
set -euo pipefail

DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
ENV_FILE=${RUSTSSO_ENV_FILE:-$DIR/.env.auth}
export COMPOSE_FILE=${COMPOSE_FILE:-$DIR/docker-compose.auth.yml}
MIGRATIONS=$DIR/../migrations

die() {
    echo "apply-migrations: $*" >&2
    exit 1
}

in_postgres() {
    docker compose --env-file "$ENV_FILE" exec -T -e PGOPTIONS='-c lock_timeout=5s -c client_min_messages=warning' \
        rustsso-postgres "$@"
}

# psql_as <role>: runs the SQL on standard input as <role>, in one transaction.
psql_as() {
    in_postgres psql -X -q -At -v ON_ERROR_STOP=1 --single-transaction -U "$1" -d rustsso -f -
}

# The value of <name> in the environment, or else in the env file.
setting() {
    local value=${!1:-}
    [[ -n $value ]] || value=$(sed -n "s/^$1=//p" "$ENV_FILE" | tail -n 1)
    # It goes into a connection URL and into a quoted SQL literal as it is.
    [[ $value =~ ^[A-Za-z0-9_-]{24,}$ ]] ||
        die "$1 must be at least 24 characters of [A-Za-z0-9_-] (openssl rand -hex 32)"
    printf '%s' "$value"
}

sha384() {
    if command -v sha384sum >/dev/null; then sha384sum "$1"; else shasum -a 384 "$1"; fi |
        cut -d ' ' -f 1
}

[[ -f $ENV_FILE ]] || die "$ENV_FILE not found"
app_password=$(setting RUSTSSO_APP_DB_PASSWORD)
admin_password=$(setting RUSTSSO_REALM_ADMIN_DB_PASSWORD)
[[ $app_password != "$admin_password" ]] || die "the two role passwords must differ"

for _ in $(seq 30); do
    in_postgres pg_isready -q -h 127.0.0.1 -U postgres -d rustsso && break
    sleep 2
done
in_postgres pg_isready -q -h 127.0.0.1 -U postgres -d rustsso || die "PostgreSQL is not ready"

echo "roles and ownership"
# `rustsso_owner` has no password: it can log in over the container's socket and nowhere
# else. The group roles are made as migration 0002 would make them, so the owner needs no
# CREATEROLE.
psql_as postgres <<'SQL'
DO $roles$
DECLARE
    wanted TEXT;
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'rustsso_owner') THEN
        CREATE ROLE rustsso_owner
            LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
    END IF;
    FOREACH wanted IN ARRAY ARRAY['rustsso_app', 'rustsso_realm_admin', 'rustsso_legal_hold'] LOOP
        IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = wanted) THEN
            EXECUTE format(
                'CREATE ROLE %I NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS',
                wanted);
        END IF;
    END LOOP;
END
$roles$;
ALTER DATABASE rustsso OWNER TO rustsso_owner;
SQL

# The table sqlx keeps, as sqlx creates it.
psql_as rustsso_owner <<'SQL'
CREATE TABLE IF NOT EXISTS _sqlx_migrations (
    version BIGINT PRIMARY KEY,
    description TEXT NOT NULL,
    installed_on TIMESTAMPTZ NOT NULL DEFAULT now(),
    success BOOLEAN NOT NULL,
    checksum BYTEA NOT NULL,
    execution_time BIGINT NOT NULL
);
SQL

for file in "$MIGRATIONS"/[0-9]*_*.sql; do
    name=$(basename "$file" .sql)
    [[ $name =~ ^[0-9]+_[a-z0-9_]+$ ]] || die "unexpected migration file name: $name"
    version=$((10#${name%%_*}))
    description=${name#*_}
    checksum=$(sha384 "$file")
    applied=$(psql_as rustsso_owner <<<"SELECT encode(checksum, 'hex') || ':' || success
                                        FROM _sqlx_migrations WHERE version = $version")
    case $applied in
        "$checksum:true")
            echo "= $name"
            continue
            ;;
        "") ;;
        *) die "$name is recorded as applied with other content, or as failed" ;;
    esac
    {
        cat "$file"
        printf "\nINSERT INTO _sqlx_migrations (version, description, success, checksum, execution_time)
                VALUES (%d, '%s', TRUE, decode('%s', 'hex'), 0);\n" \
            "$version" "${description//_/ }" "$checksum"
    } | psql_as rustsso_owner >/dev/null
    echo "+ $name"
done

echo "jti replay store"
# The statements of `sso_oidc::PgJtiReplayStore::install` (crates/sso-oidc/src/replay.rs).
# `serve` checks the result when machine identities are enabled, and refuses a store that
# is missing or within reach of `rustsso_app`.
psql_as rustsso_owner <<'SQL'
CREATE SCHEMA IF NOT EXISTS rustsso_oidc;
CREATE TABLE IF NOT EXISTS rustsso_oidc.nhi_jti_claims (
    realm_id         TEXT        NOT NULL,
    assertion_sha256 BYTEA       NOT NULL CHECK (octet_length(assertion_sha256) = 32),
    expires_at       TIMESTAMPTZ NOT NULL,
    claimed_at       TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (realm_id, assertion_sha256)
);
CREATE INDEX IF NOT EXISTS nhi_jti_claims_expires_at
    ON rustsso_oidc.nhi_jti_claims (expires_at);
REVOKE ALL ON SCHEMA rustsso_oidc FROM PUBLIC, rustsso_app, rustsso_legal_hold;
REVOKE ALL ON rustsso_oidc.nhi_jti_claims
    FROM PUBLIC, rustsso_app, rustsso_legal_hold, rustsso_realm_admin;
GRANT USAGE ON SCHEMA rustsso_oidc TO rustsso_realm_admin;
GRANT SELECT, INSERT, DELETE ON rustsso_oidc.nhi_jti_claims TO rustsso_realm_admin;
SQL

echo "login passwords"
printf "ALTER ROLE rustsso_app LOGIN PASSWORD '%s';\nALTER ROLE rustsso_realm_admin LOGIN PASSWORD '%s';\n" \
    "$app_password" "$admin_password" | psql_as postgres

echo "verification"
# Everything below is compared with what migrations 0001..0007 and the steps above leave
# behind, exactly: a privilege too many fails like one too few. A later migration that
# adds a table or a grant has to be added here too, or this refuses it.
failed=$(
    psql_as postgres <<'SQL'
-- The invariant of migration 0002, by its own function: raises if rustsso_app or
-- rustsso_realm_admin can reach legal_hold_vault by any route.
DO $$ BEGIN PERFORM assert_legal_hold_vault_isolated(); END $$;

WITH roles (role) AS (
    VALUES ('rustsso_app'), ('rustsso_realm_admin'), ('rustsso_legal_hold')
), privileges (privilege) AS (
    VALUES ('SELECT'), ('INSERT'), ('UPDATE'), ('DELETE'), ('TRUNCATE'), ('REFERENCES'), ('TRIGGER')
), tables AS (
    SELECT c.oid, n.nspname AS schema, c.relname AS name, c.relowner::regrole::text AS owner,
           c.relrowsecurity AND c.relforcerowsecurity AS protected
    FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
    WHERE c.relkind IN ('r', 'p') AND n.nspname IN ('public', 'rustsso_oidc')
), grants AS (
    -- `held` is the privilege on the table as a whole: a grant on some of its columns is
    -- not that, and is compared column by column further down.
    SELECT role, oid, schema, name, privilege,
           has_table_privilege(role, oid, privilege) AS held,
           CASE
               WHEN schema = 'rustsso_oidc'
                   THEN role = 'rustsso_realm_admin' AND privilege IN ('SELECT', 'INSERT', 'DELETE')
               WHEN role = 'rustsso_legal_hold'
                   THEN name = 'legal_hold_vault' AND privilege IN ('SELECT', 'INSERT', 'DELETE')
               WHEN name IN ('legal_hold_vault', 'break_glass_consumed', '_sqlx_migrations') THEN FALSE
               WHEN name = 'admin_sessions'
                   THEN role = 'rustsso_realm_admin' AND privilege IN ('SELECT', 'INSERT', 'UPDATE')
               WHEN name IN ('totp_enrollments', 'user_portal_sessions', 'realm_signup_invites',
                             'realm_signing_keys', 'organizations', 'organization_memberships',
                             'scim_groups', 'scim_group_members', 'auth_rate_limit_buckets')
                   THEN role = 'rustsso_app' AND privilege IN ('SELECT', 'INSERT', 'UPDATE')
               WHEN name IN ('ephemeral_state_entries', 'organization_domains')
                   THEN role = 'rustsso_app' AND privilege IN ('SELECT', 'INSERT', 'UPDATE', 'DELETE')
               WHEN name IN ('realms', 'reconcile_snapshots', 'audit_events') THEN privilege = 'SELECT'
               WHEN name = 'pii_encryption_keys' THEN privilege IN ('SELECT', 'INSERT', 'UPDATE')
               ELSE privilege IN ('SELECT', 'INSERT', 'UPDATE', 'DELETE')
           END AS wanted
    FROM roles, privileges, tables
), enterprise (name, columns) AS (
    -- Migration 0007, table by table with every column in order.
    VALUES
        ('ephemeral_state_entries',
         'realm_id namespace state_key payload expires_at consumed_at created_at'),
        ('realm_signing_keys',
         'realm_id kid algorithm public_jwk encrypted_pkcs8 nonce key_version state created_at '
         'rotated_at grace_until retired_at'),
        ('organizations', 'realm_id id slug display_name status created_at updated_at'),
        ('organization_domains',
         'realm_id org_id domain verified_at default_idp_slug verification_token_hash'),
        ('organization_memberships', 'realm_id org_id subject_id role created_at revoked_at'),
        ('scim_groups', 'realm_id id external_id display_name active created_at updated_at'),
        ('scim_group_members', 'realm_id group_id subject_id added_at removed_at'),
        ('auth_rate_limit_buckets',
         'realm_id bucket_key window_start count blocked_until updated_at')
), policies (name, policy, rule) AS (
    SELECT name, 'realm_isolation',
           'PERMISSIVE ALL {public} (realm_id = app_realm_id()) (realm_id = app_realm_id())'
    FROM enterprise
    UNION ALL
    VALUES ('ephemeral_state_entries', 'delete_expired_only',
            'RESTRICTIVE DELETE {public} (expires_at <= now()) -')
)
SELECT format('%s must%s have %s on %s.%s', role, CASE WHEN wanted THEN '' ELSE ' not' END,
              privilege, schema, name)
FROM grants WHERE held IS DISTINCT FROM wanted
UNION ALL
-- Column by column: what the table grants and nothing else, except that audit_events is
-- inserted into through exactly the nine columns migration 0002 names, so that the
-- application chooses neither event_id nor occurred_at.
SELECT format('%s must%s have %s on column %s.%s.%s', role,
              CASE WHEN column_wanted THEN '' ELSE ' not' END, privilege, schema, name, attname)
FROM (SELECT g.*, a.attname,
             has_column_privilege(g.role, g.oid, a.attnum, g.privilege) AS column_held,
             g.wanted OR (g.schema = 'public' AND g.name = 'audit_events' AND g.privilege = 'INSERT'
                          AND g.role IN ('rustsso_app', 'rustsso_realm_admin')
                          AND a.attname IN ('realm_id', 'tenant_id', 'subject_sub', 'actor_sub',
                                            'auth_method', 'event_type', 'outcome', 'ip_country',
                                            'metadata')) AS column_wanted
      FROM grants g JOIN pg_attribute a ON a.attrelid = g.oid AND a.attnum > 0 AND NOT a.attisdropped
      WHERE g.privilege IN ('SELECT', 'INSERT', 'UPDATE', 'REFERENCES')
        AND g.held IS NOT DISTINCT FROM g.wanted) AS columns
WHERE column_held IS DISTINCT FROM column_wanted
UNION ALL
-- No migration gives anybody a privilege to pass on, and none of the comparisons above sees
-- it: to the holder itself such a grant looks like any other. Whoever holds it, on a table,
-- view or sequence as a whole or on one column.
SELECT format('%s must not have %s on %s.%s WITH GRANT OPTION',
              CASE WHEN g.grantee = 0 THEN 'PUBLIC' ELSE pg_get_userbyid(g.grantee) END,
              g.privilege, n.nspname, g.name)
FROM (SELECT c.relnamespace, c.relowner, c.relname::text AS name, acl.grantee,
             acl.privilege_type AS privilege
      FROM pg_class c CROSS JOIN LATERAL aclexplode(c.relacl) AS acl
      WHERE acl.is_grantable
      UNION ALL
      SELECT c.relnamespace, c.relowner, format('%s.%s', c.relname, a.attname), acl.grantee,
             acl.privilege_type
      FROM pg_class c JOIN pg_attribute a ON a.attrelid = c.oid AND NOT a.attisdropped
      CROSS JOIN LATERAL aclexplode(a.attacl) AS acl
      WHERE acl.is_grantable) AS g
JOIN pg_namespace n ON n.oid = g.relnamespace
WHERE n.nspname IN ('public', 'rustsso_oidc') AND g.grantee <> g.relowner
UNION ALL
SELECT format('%s.%s must have row-level security both enabled and forced', schema, name)
FROM tables
WHERE schema = 'public' AND NOT protected
  AND name NOT IN ('realms', 'legal_hold_vault', 'break_glass_consumed', '_sqlx_migrations')
UNION ALL
SELECT format('public.%s must have exactly the columns: %s', name, columns)
FROM enterprise
WHERE columns IS DISTINCT FROM (
    SELECT string_agg(a.attname, ' ' ORDER BY a.attnum)
    FROM tables t JOIN pg_attribute a ON a.attrelid = t.oid AND a.attnum > 0 AND NOT a.attisdropped
    WHERE t.schema = 'public' AND t.name = enterprise.name)
UNION ALL
-- Its policies too: permissive ones are OR-ed, so a single one too many opens the table.
SELECT format('public.%s must%s have policy %s: %s', COALESCE(w.name, p.tablename),
              CASE WHEN w.name IS NULL THEN ' not' ELSE '' END,
              COALESCE(w.policy, p.policyname), COALESCE(w.rule, p.rule))
FROM policies w
FULL JOIN (SELECT tablename::text, policyname::text,
                  concat_ws(' ', permissive, cmd, roles, COALESCE(qual, '-'),
                            COALESCE(with_check, '-')) AS rule
           FROM pg_policies
           WHERE schemaname = 'public' AND tablename IN (SELECT name FROM enterprise)) AS p
    ON p.tablename = w.name AND p.policyname = w.policy AND p.rule = w.rule
WHERE w.name IS NULL OR p.tablename IS NULL
UNION ALL
SELECT format('%s.%s must be owned by rustsso_owner, not %s', schema, name, owner)
FROM tables WHERE owner <> 'rustsso_owner'
UNION ALL
SELECT format('%s must not be SUPERUSER, BYPASSRLS, CREATEDB, CREATEROLE or REPLICATION', rolname)
FROM pg_roles
WHERE rolname LIKE 'rustsso\_%'
  AND (rolsuper OR rolbypassrls OR rolcreatedb OR rolcreaterole OR rolreplication)
UNION ALL
SELECT format('%s must not be a member of %s', role, other.rolname)
FROM roles, pg_roles other
WHERE other.rolname <> role AND pg_has_role(role, other.oid, 'MEMBER')
UNION ALL
SELECT format('%s must not have CREATE on schema public or on the database', role)
FROM roles
WHERE has_schema_privilege(role, 'public', 'CREATE')
   OR has_database_privilege(role, current_database(), 'CREATE')
UNION ALL
SELECT format('%s must%s reach schema rustsso_oidc', role,
              CASE WHEN role = 'rustsso_realm_admin' THEN ' use, and not create in,' ELSE ' not' END)
FROM roles
WHERE has_schema_privilege(role, 'rustsso_oidc', 'CREATE')
   OR has_schema_privilege(role, 'rustsso_oidc', 'USAGE') IS DISTINCT FROM (role = 'rustsso_realm_admin')
UNION ALL
SELECT format('%s must be able to log in with a password', rolname)
FROM pg_authid
WHERE rolname IN ('rustsso_app', 'rustsso_realm_admin') AND NOT (rolcanlogin AND rolpassword IS NOT NULL)
UNION ALL
SELECT 'rustsso_legal_hold must not be able to log in'
FROM pg_roles WHERE rolname = 'rustsso_legal_hold' AND rolcanlogin
UNION ALL
SELECT format('migration %s must be recorded as applied', wanted)
FROM generate_series(1, 7) AS wanted
WHERE NOT EXISTS (SELECT 1 FROM _sqlx_migrations WHERE version = wanted AND success);
SQL
)
[[ -z $failed ]] || die "the database is not as it should be:"$'\n'"$failed"
echo "ok: schema, roles and grants are in place"
