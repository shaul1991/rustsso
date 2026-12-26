-- Forced row-level security, database roles and grants, append-only (WORM) audit log,
-- irreversible PII key shredding.
--
-- Session contract (set per transaction by sso-storage, never per connection):
--   app.realm_id      realm of the request. Unset or '' => every protected table has 0 rows.
--   app.tenant_id     tenant of the request (UUID). Selects the rows of exactly that tenant in
--                     the tenant-scoped tables. Unset => only rows that belong to no tenant.
--   app.tenant_scope  'all' = every tenant of the realm. Honoured only for a member of the
--                     rustsso_realm_admin role, and only while app.tenant_id is unset.
--
-- The realm and tenant settings are chosen by the connected role itself, so they guard against
-- application bugs, not against arbitrary SQL in that role. The all-tenant scope is different:
-- it is bound to role membership, which rustsso_app cannot give itself.
-- Superusers and BYPASSRLS roles are never restricted; the server must not connect as one.

-- ---------------------------------------------------------------------------------------
-- Roles
-- ---------------------------------------------------------------------------------------
-- rustsso_app          request handling. One realm, at most one tenant per transaction.
-- rustsso_realm_admin  realm-wide flows that span tenants (sign-in membership resolution,
--                      API-key lookup, operator tooling). Never granted to rustsso_app.
-- rustsso_legal_hold   statutory-retention jobs. Access to legal_hold_vault only.
-- All are created without LOGIN; an operator (or sso_storage::provision_login_role) enables
-- login. Roles are cluster-wide, so a role that already exists is reused, but only if it
-- cannot sidestep row-level security or reach another role's privileges.
DO $roles$
DECLARE
    wanted TEXT;
BEGIN
    FOREACH wanted IN ARRAY ARRAY['rustsso_app', 'rustsso_realm_admin', 'rustsso_legal_hold'] LOOP
        IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = wanted) THEN
            EXECUTE format(
                'CREATE ROLE %I NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS',
                wanted
            );
        END IF;
        IF EXISTS (
            SELECT 1 FROM pg_roles
            WHERE rolname = wanted AND (rolsuper OR rolbypassrls OR rolcreaterole)
        ) THEN
            RAISE EXCEPTION 'role % must not be SUPERUSER, BYPASSRLS or CREATEROLE', wanted;
        END IF;
    END LOOP;
    IF pg_has_role('rustsso_app', 'rustsso_realm_admin', 'MEMBER') THEN
        RAISE EXCEPTION 'rustsso_app must not be a member of rustsso_realm_admin';
    END IF;
    IF pg_has_role('rustsso_app', 'rustsso_legal_hold', 'MEMBER')
        OR pg_has_role('rustsso_realm_admin', 'rustsso_legal_hold', 'MEMBER') THEN
        RAISE EXCEPTION 'rustsso_app and rustsso_realm_admin must not be members of rustsso_legal_hold';
    END IF;
END
$roles$;

-- ---------------------------------------------------------------------------------------
-- Session context accessors (the single definition of "fail closed")
-- ---------------------------------------------------------------------------------------
-- A custom setting that was SET LOCAL in an earlier transaction reads back as '' rather than
-- NULL, so '' is folded into NULL. Comparing a column with NULL is never true => 0 rows.
CREATE FUNCTION app_realm_id() RETURNS TEXT
    LANGUAGE sql STABLE PARALLEL SAFE
    RETURN NULLIF(current_setting('app.realm_id', true), '');

-- A value that is not a UUID raises an error, which is also fail-closed.
CREATE FUNCTION app_tenant_id() RETURNS UUID
    LANGUAGE sql STABLE PARALLEL SAFE
    RETURN NULLIF(current_setting('app.tenant_id', true), '')::UUID;

-- True only for a member of rustsso_realm_admin that asked for the all-tenant scope and named
-- no tenant. The setting alone is not enough: rustsso_app can set it, but is not a member.
CREATE FUNCTION app_all_tenants() RETURNS BOOLEAN
    LANGUAGE sql STABLE PARALLEL SAFE
    RETURN pg_has_role(current_user, 'rustsso_realm_admin', 'MEMBER')
        AND NULLIF(current_setting('app.tenant_id', true), '') IS NULL
        AND COALESCE(current_setting('app.tenant_scope', true), '') = 'all';

-- ---------------------------------------------------------------------------------------
-- Forced row-level security
-- ---------------------------------------------------------------------------------------
-- FORCE makes the policies apply to the table owner too. No policy => no rows. Every policy
-- pins the realm for reads (USING) and writes (WITH CHECK). Three shapes:
--   realm_isolation         realm only.
--   realm_tenant_isolation  realm + tenant. Where tenant_id is NOT NULL the row needs the
--                           matching tenant context. Where tenant_id is nullable, a row
--                           without a tenant is a realm-level row: visible without a tenant
--                           context, hidden inside one.
--   impersonation_sessions  owned by the operator's realm; the target realm may only SELECT.
ALTER TABLE subjects ENABLE ROW LEVEL SECURITY;
ALTER TABLE subjects FORCE ROW LEVEL SECURITY;
CREATE POLICY realm_isolation ON subjects
    USING (realm_id = app_realm_id())
    WITH CHECK (realm_id = app_realm_id());

ALTER TABLE identities ENABLE ROW LEVEL SECURITY;
ALTER TABLE identities FORCE ROW LEVEL SECURITY;
CREATE POLICY realm_isolation ON identities
    USING (realm_id = app_realm_id())
    WITH CHECK (realm_id = app_realm_id());

ALTER TABLE verification_claims ENABLE ROW LEVEL SECURITY;
ALTER TABLE verification_claims FORCE ROW LEVEL SECURITY;
CREATE POLICY realm_isolation ON verification_claims
    USING (realm_id = app_realm_id())
    WITH CHECK (realm_id = app_realm_id());

ALTER TABLE consent_records ENABLE ROW LEVEL SECURITY;
ALTER TABLE consent_records FORCE ROW LEVEL SECURITY;
CREATE POLICY realm_isolation ON consent_records
    USING (realm_id = app_realm_id())
    WITH CHECK (realm_id = app_realm_id());

ALTER TABLE pii_encryption_keys ENABLE ROW LEVEL SECURITY;
ALTER TABLE pii_encryption_keys FORCE ROW LEVEL SECURITY;
CREATE POLICY realm_isolation ON pii_encryption_keys
    USING (realm_id = app_realm_id())
    WITH CHECK (realm_id = app_realm_id());

ALTER TABLE pii_vault ENABLE ROW LEVEL SECURITY;
ALTER TABLE pii_vault FORCE ROW LEVEL SECURITY;
CREATE POLICY realm_isolation ON pii_vault
    USING (realm_id = app_realm_id())
    WITH CHECK (realm_id = app_realm_id());

ALTER TABLE webauthn_credentials ENABLE ROW LEVEL SECURITY;
ALTER TABLE webauthn_credentials FORCE ROW LEVEL SECURITY;
CREATE POLICY realm_isolation ON webauthn_credentials
    USING (realm_id = app_realm_id())
    WITH CHECK (realm_id = app_realm_id());

ALTER TABLE recovery_codes ENABLE ROW LEVEL SECURITY;
ALTER TABLE recovery_codes FORCE ROW LEVEL SECURITY;
CREATE POLICY realm_isolation ON recovery_codes
    USING (realm_id = app_realm_id())
    WITH CHECK (realm_id = app_realm_id());

ALTER TABLE recovery_cooldowns ENABLE ROW LEVEL SECURITY;
ALTER TABLE recovery_cooldowns FORCE ROW LEVEL SECURITY;
CREATE POLICY realm_isolation ON recovery_cooldowns
    USING (realm_id = app_realm_id())
    WITH CHECK (realm_id = app_realm_id());

ALTER TABLE clients ENABLE ROW LEVEL SECURITY;
ALTER TABLE clients FORCE ROW LEVEL SECURITY;
CREATE POLICY realm_isolation ON clients
    USING (realm_id = app_realm_id())
    WITH CHECK (realm_id = app_realm_id());

ALTER TABLE jwks_keys ENABLE ROW LEVEL SECURITY;
ALTER TABLE jwks_keys FORCE ROW LEVEL SECURITY;
CREATE POLICY realm_isolation ON jwks_keys
    USING (realm_id = app_realm_id())
    WITH CHECK (realm_id = app_realm_id());

ALTER TABLE refresh_token_families ENABLE ROW LEVEL SECURITY;
ALTER TABLE refresh_token_families FORCE ROW LEVEL SECURITY;
CREATE POLICY realm_isolation ON refresh_token_families
    USING (realm_id = app_realm_id())
    WITH CHECK (realm_id = app_realm_id());

ALTER TABLE impersonation_sessions ENABLE ROW LEVEL SECURITY;
ALTER TABLE impersonation_sessions FORCE ROW LEVEL SECURITY;
CREATE POLICY realm_isolation ON impersonation_sessions
    USING (realm_id = app_realm_id())
    WITH CHECK (realm_id = app_realm_id());
-- UPDATE and DELETE must also pass realm_isolation, so this grants reading and nothing else.
CREATE POLICY target_realm_read ON impersonation_sessions
    FOR SELECT
    USING (target_realm_id = app_realm_id());

ALTER TABLE pairwise_subject_map ENABLE ROW LEVEL SECURITY;
ALTER TABLE pairwise_subject_map FORCE ROW LEVEL SECURITY;
CREATE POLICY realm_isolation ON pairwise_subject_map
    USING (realm_id = app_realm_id())
    WITH CHECK (realm_id = app_realm_id());

ALTER TABLE tenants ENABLE ROW LEVEL SECURITY;
ALTER TABLE tenants FORCE ROW LEVEL SECURITY;
CREATE POLICY realm_tenant_isolation ON tenants
    USING (
        realm_id = app_realm_id()
        AND (tenant_id = app_tenant_id() OR app_all_tenants())
    )
    WITH CHECK (
        realm_id = app_realm_id()
        AND (tenant_id = app_tenant_id() OR app_all_tenants())
    );

ALTER TABLE tenant_memberships ENABLE ROW LEVEL SECURITY;
ALTER TABLE tenant_memberships FORCE ROW LEVEL SECURITY;
CREATE POLICY realm_tenant_isolation ON tenant_memberships
    USING (
        realm_id = app_realm_id()
        AND (tenant_id = app_tenant_id() OR app_all_tenants())
    )
    WITH CHECK (
        realm_id = app_realm_id()
        AND (tenant_id = app_tenant_id() OR app_all_tenants())
    );

ALTER TABLE nhi_principals ENABLE ROW LEVEL SECURITY;
ALTER TABLE nhi_principals FORCE ROW LEVEL SECURITY;
CREATE POLICY realm_isolation ON nhi_principals
    USING (realm_id = app_realm_id())
    WITH CHECK (realm_id = app_realm_id());

ALTER TABLE legacy_api_keys ENABLE ROW LEVEL SECURITY;
ALTER TABLE legacy_api_keys FORCE ROW LEVEL SECURITY;
CREATE POLICY realm_tenant_isolation ON legacy_api_keys
    USING (
        realm_id = app_realm_id()
        AND (
            tenant_id = app_tenant_id()
            OR (tenant_id IS NULL AND app_tenant_id() IS NULL)
            OR app_all_tenants()
        )
    )
    WITH CHECK (
        realm_id = app_realm_id()
        AND (
            tenant_id = app_tenant_id()
            OR (tenant_id IS NULL AND app_tenant_id() IS NULL)
            OR app_all_tenants()
        )
    );

ALTER TABLE federated_idps ENABLE ROW LEVEL SECURITY;
ALTER TABLE federated_idps FORCE ROW LEVEL SECURITY;
CREATE POLICY realm_tenant_isolation ON federated_idps
    USING (
        realm_id = app_realm_id()
        AND (tenant_id = app_tenant_id() OR app_all_tenants())
    )
    WITH CHECK (
        realm_id = app_realm_id()
        AND (tenant_id = app_tenant_id() OR app_all_tenants())
    );

ALTER TABLE hitl_approval_requests ENABLE ROW LEVEL SECURITY;
ALTER TABLE hitl_approval_requests FORCE ROW LEVEL SECURITY;
CREATE POLICY realm_isolation ON hitl_approval_requests
    USING (realm_id = app_realm_id())
    WITH CHECK (realm_id = app_realm_id());

ALTER TABLE audit_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE audit_events FORCE ROW LEVEL SECURITY;
CREATE POLICY realm_tenant_isolation ON audit_events
    USING (
        realm_id = app_realm_id()
        AND (
            tenant_id = app_tenant_id()
            OR (tenant_id IS NULL AND app_tenant_id() IS NULL)
            OR app_all_tenants()
        )
    )
    WITH CHECK (
        realm_id = app_realm_id()
        AND (
            tenant_id = app_tenant_id()
            OR (tenant_id IS NULL AND app_tenant_id() IS NULL)
            OR app_all_tenants()
        )
    );

ALTER TABLE sms_rate_buckets ENABLE ROW LEVEL SECURITY;
ALTER TABLE sms_rate_buckets FORCE ROW LEVEL SECURITY;
CREATE POLICY realm_isolation ON sms_rate_buckets
    USING (realm_id = app_realm_id())
    WITH CHECK (realm_id = app_realm_id());

-- ---------------------------------------------------------------------------------------
-- Append-only audit log (WORM)
-- ---------------------------------------------------------------------------------------
-- Applies to every role, including the table owner and superusers.
CREATE FUNCTION audit_events_reject_mutation() RETURNS trigger
    LANGUAGE plpgsql AS $worm$
BEGIN
    RAISE EXCEPTION 'audit_events is append-only: % is not allowed', TG_OP
        USING ERRCODE = 'WORM1';
END
$worm$;

CREATE TRIGGER audit_events_worm_row
    BEFORE UPDATE OR DELETE ON audit_events
    FOR EACH ROW EXECUTE FUNCTION audit_events_reject_mutation();

CREATE TRIGGER audit_events_worm_truncate
    BEFORE TRUNCATE ON audit_events
    FOR EACH STATEMENT EXECUTE FUNCTION audit_events_reject_mutation();

-- ---------------------------------------------------------------------------------------
-- Crypto-shredding is one-way
-- ---------------------------------------------------------------------------------------
-- Once shredded_at is set the key row can be neither changed nor deleted, so no new key can
-- ever be attached to that subject. (Old row versions that still hold the wrapped key leave
-- the heap with VACUUM; the wrapping KMS key is the control for backups and WAL.)
CREATE FUNCTION pii_encryption_keys_reject_unshred() RETURNS trigger
    LANGUAGE plpgsql AS $shred$
BEGIN
    RAISE EXCEPTION 'PII key of subject % was shredded: % is not allowed', OLD.sub, TG_OP
        USING ERRCODE = 'WORM2';
END
$shred$;

CREATE TRIGGER pii_encryption_keys_shred_is_final
    BEFORE UPDATE OR DELETE ON pii_encryption_keys
    FOR EACH ROW WHEN (OLD.shredded_at IS NOT NULL)
    EXECUTE FUNCTION pii_encryption_keys_reject_unshred();

-- ---------------------------------------------------------------------------------------
-- Grants (least privilege; a table added later is invisible until it is granted)
-- ---------------------------------------------------------------------------------------
REVOKE ALL ON ALL TABLES IN SCHEMA public FROM rustsso_app, rustsso_realm_admin, rustsso_legal_hold;
REVOKE ALL ON TABLE legal_hold_vault FROM PUBLIC;

GRANT USAGE ON SCHEMA public TO rustsso_app, rustsso_realm_admin, rustsso_legal_hold;

-- rustsso_realm_admin gets the same table privileges as rustsso_app; what differs is the
-- all-tenant scope in the policies above.

-- Realm definitions and reconcile history are written by the migration owner (GitOps apply).
GRANT SELECT ON realms, reconcile_snapshots TO rustsso_app, rustsso_realm_admin;

GRANT SELECT, INSERT, UPDATE, DELETE ON
    subjects,
    identities,
    verification_claims,
    consent_records,
    pii_vault,
    webauthn_credentials,
    recovery_codes,
    recovery_cooldowns,
    clients,
    jwks_keys,
    refresh_token_families,
    impersonation_sessions,
    pairwise_subject_map,
    tenants,
    tenant_memberships,
    nhi_principals,
    legacy_api_keys,
    federated_idps,
    hitl_approval_requests,
    sms_rate_buckets
TO rustsso_app, rustsso_realm_admin;

-- Key rows are never deleted: shredding is an UPDATE.
GRANT SELECT, INSERT, UPDATE ON pii_encryption_keys TO rustsso_app, rustsso_realm_admin;

-- Append-only, and the application cannot choose event_id or occurred_at.
GRANT SELECT ON audit_events TO rustsso_app, rustsso_realm_admin;
GRANT INSERT (realm_id, tenant_id, subject_sub, actor_sub, auth_method, event_type, outcome, ip_country, metadata)
    ON audit_events TO rustsso_app, rustsso_realm_admin;

-- legal_hold_vault: the dedicated role only. Records are written once and purged at expiry.
GRANT SELECT, INSERT, DELETE ON legal_hold_vault TO rustsso_legal_hold;

-- Legal-hold isolation invariant. Raises (SQLSTATE LHACL) if rustsso_app or rustsso_realm_admin
-- can reach legal_hold_vault by any route. Every role either of them can act as is inspected:
-- the role itself, roles whose privileges it inherits ('USAGE') and roles it may only switch
-- to with SET ROLE ('SET', i.e. NOINHERIT memberships), directly or through a chain. Such a
-- role must not be SUPERUSER or BYPASSRLS, and must hold no table-level and no column-level
-- privilege on the table (has_*_privilege also counts grants to PUBLIC).
-- Run at the end of this migration; callable at any time to detect later drift.
CREATE FUNCTION assert_legal_hold_vault_isolated() RETURNS void
    LANGUAGE plpgsql STABLE AS $legal_hold_acl$
DECLARE
    vault CONSTANT regclass := 'public.legal_hold_vault'::regclass;
    server_role TEXT;
    reachable RECORD;
    exposed_column NAME;
BEGIN
    FOREACH server_role IN ARRAY ARRAY['rustsso_app', 'rustsso_realm_admin'] LOOP
        FOR reachable IN
            SELECT r.oid, r.rolname, r.rolsuper, r.rolbypassrls
            FROM pg_roles r
            WHERE pg_has_role(server_role, r.oid, 'USAGE') OR pg_has_role(server_role, r.oid, 'SET')
            ORDER BY r.rolname
        LOOP
            IF reachable.rolsuper OR reachable.rolbypassrls THEN
                RAISE EXCEPTION 'legal_hold_vault isolation: % can act as %, which is SUPERUSER or BYPASSRLS',
                    server_role, reachable.rolname
                    USING ERRCODE = 'LHACL';
            END IF;

            IF has_table_privilege(
                reachable.oid, vault, 'SELECT, INSERT, UPDATE, DELETE, TRUNCATE, REFERENCES, TRIGGER'
            ) THEN
                RAISE EXCEPTION 'legal_hold_vault isolation: % can act as %, which has a table privilege',
                    server_role, reachable.rolname
                    USING ERRCODE = 'LHACL';
            END IF;

            SELECT a.attname INTO exposed_column
            FROM pg_attribute a
            WHERE a.attrelid = vault
              AND a.attnum > 0
              AND NOT a.attisdropped
              AND has_column_privilege(
                  reachable.oid, vault, a.attname, 'SELECT, INSERT, UPDATE, REFERENCES'
              )
            ORDER BY a.attnum
            LIMIT 1;
            IF FOUND THEN
                RAISE EXCEPTION 'legal_hold_vault isolation: % can act as %, which has a privilege on column %',
                    server_role, reachable.rolname, exposed_column
                    USING ERRCODE = 'LHACL';
            END IF;
        END LOOP;
    END LOOP;
END
$legal_hold_acl$;

SELECT assert_legal_hold_vault_isolated();
