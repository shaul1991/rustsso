-- Shared state for several replicas, encrypted signing keys, organizations, SCIM groups and
-- rate limiting. Additive: nothing that exists is altered.
--
-- Every table is scoped to a realm by forced row-level security and is reachable by
-- rustsso_app only. DELETE is granted on two tables: `ephemeral_state_entries`, where a
-- policy limits it to expired rows, and `organization_domains`, where a released domain has
-- to become claimable again. Everywhere else a row is ended by an UPDATE.

-- Single-use and short-lived state that every replica has to agree on. `state_key` is an
-- opaque identifier or the digest of a secret, never the secret itself. An entry is spent by
-- `SET consumed_at = now() WHERE consumed_at IS NULL AND expires_at > now()`, one statement,
-- so of any number of concurrent attempts exactly one gets the payload. The spent row stays
-- until it expires and keeps its key taken.
CREATE TABLE ephemeral_state_entries (
    realm_id     TEXT NOT NULL REFERENCES realms (realm_id) ON DELETE CASCADE,
    namespace    TEXT NOT NULL CHECK (namespace IN (
        'consent', 'login_binding', 'idp_tx', 'saml_replay', 'par_uri', 'device_code', 'dpop_jti'
    )),
    state_key    TEXT NOT NULL CHECK (char_length(state_key) BETWEEN 1 AND 512),
    payload      JSONB NOT NULL,
    expires_at   TIMESTAMPTZ NOT NULL,
    consumed_at  TIMESTAMPTZ,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (realm_id, namespace, state_key),
    CHECK (expires_at > created_at)
);
CREATE INDEX ephemeral_state_entries_expiry_idx ON ephemeral_state_entries (realm_id, expires_at);

-- Token signing keys. The PKCS#8 document is stored only as AES-256-GCM ciphertext under the
-- key-encryption key `key_version` names; realm, kid and key version are bound into it as
-- associated data (`sso_storage::PgSigningKeyStore`), so a row copied to another realm or kid
-- does not decrypt. A key that no longer signs keeps no private material at all.
CREATE TABLE realm_signing_keys (
    realm_id         TEXT NOT NULL REFERENCES realms (realm_id) ON DELETE CASCADE,
    kid              TEXT NOT NULL CHECK (char_length(kid) BETWEEN 1 AND 256),
    algorithm        TEXT NOT NULL CHECK (algorithm IN ('EdDSA', 'ES256')),
    public_jwk       JSONB NOT NULL,
    encrypted_pkcs8  BYTEA NOT NULL,
    nonce            BYTEA NOT NULL,
    key_version      SMALLINT NOT NULL DEFAULT 1 CHECK (key_version >= 1),
    state            TEXT NOT NULL CHECK (state IN ('active', 'verify_only', 'retired')),
    created_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    rotated_at       TIMESTAMPTZ,
    grace_until      TIMESTAMPTZ,
    retired_at       TIMESTAMPTZ,
    PRIMARY KEY (realm_id, kid),
    -- The published key: a JWK object of this kid, without the private member.
    CONSTRAINT realm_signing_keys_public_jwk CHECK (
        jsonb_typeof(public_jwk) = 'object'
        AND public_jwk @> jsonb_build_object('kid', kid)
        AND NOT jsonb_exists(public_jwk, 'd')
    ),
    -- ciphertext = document + 16-byte tag, nonce = 96 bits; nothing once it stops signing.
    CONSTRAINT realm_signing_keys_private_material CHECK (
        CASE WHEN state = 'active'
             THEN octet_length(encrypted_pkcs8) > 16 AND octet_length(nonce) = 12
             ELSE octet_length(encrypted_pkcs8) = 0 AND octet_length(nonce) = 0 END
    ),
    CONSTRAINT realm_signing_keys_lifecycle CHECK (
        (state = 'active') = (rotated_at IS NULL)
        AND (rotated_at IS NULL) = (grace_until IS NULL)
        AND (state = 'retired') = (retired_at IS NOT NULL)
        AND grace_until >= rotated_at
        -- A key is not retired while a token it signed may still be accepted.
        AND retired_at >= grace_until
    )
);
-- At most one signing key per realm at any time.
CREATE UNIQUE INDEX realm_signing_keys_one_active_idx ON realm_signing_keys (realm_id)
    WHERE state = 'active';

-- Organizations: the business customers inside a realm.
CREATE TABLE organizations (
    realm_id      TEXT NOT NULL REFERENCES realms (realm_id) ON DELETE CASCADE,
    id            UUID NOT NULL DEFAULT gen_random_uuid(),
    slug          TEXT NOT NULL CHECK (slug ~ '^[a-z0-9][a-z0-9-]{0,62}$'),
    display_name  TEXT NOT NULL CHECK (btrim(display_name) <> '' AND char_length(display_name) <= 200),
    status        TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'disabled')),
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (realm_id, id),
    UNIQUE (realm_id, slug)
);

-- E-mail domains of an organization. A claim counts for nothing until it is verified; the
-- pending token is stored as its SHA-256 and is gone once the domain is verified.
CREATE TABLE organization_domains (
    realm_id                 TEXT NOT NULL,
    org_id                   UUID NOT NULL,
    -- Lower case; an internationalized name in its ASCII (punycode) form.
    domain                   TEXT NOT NULL CHECK (
        char_length(domain) <= 253
        AND domain ~ '^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])$'
    ),
    verified_at              TIMESTAMPTZ,
    default_idp_slug         TEXT CHECK (char_length(default_idp_slug) BETWEEN 1 AND 128),
    verification_token_hash  BYTEA CHECK (octet_length(verification_token_hash) = 32),
    PRIMARY KEY (realm_id, org_id, domain),
    UNIQUE (realm_id, domain),
    FOREIGN KEY (realm_id, org_id) REFERENCES organizations (realm_id, id) ON DELETE CASCADE,
    CONSTRAINT organization_domains_verification
        CHECK ((verified_at IS NULL) = (verification_token_hash IS NOT NULL))
);

-- One row per member. Removing a member sets revoked_at, adding it again clears it.
CREATE TABLE organization_memberships (
    realm_id    TEXT NOT NULL,
    org_id      UUID NOT NULL,
    subject_id  UUID NOT NULL,
    role        TEXT NOT NULL CHECK (role IN ('member', 'admin', 'owner')),
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    revoked_at  TIMESTAMPTZ,
    PRIMARY KEY (realm_id, org_id, subject_id),
    FOREIGN KEY (realm_id, org_id) REFERENCES organizations (realm_id, id) ON DELETE CASCADE,
    FOREIGN KEY (realm_id, subject_id) REFERENCES subjects (realm_id, sub) ON DELETE CASCADE
);
CREATE INDEX organization_memberships_subject_idx ON organization_memberships (realm_id, subject_id);

-- SCIM 2.0 groups. A deleted group is an inactive one without members.
CREATE TABLE scim_groups (
    realm_id      TEXT NOT NULL REFERENCES realms (realm_id) ON DELETE CASCADE,
    id            UUID NOT NULL DEFAULT gen_random_uuid(),
    external_id   TEXT CHECK (char_length(external_id) BETWEEN 1 AND 256),
    display_name  TEXT NOT NULL CHECK (btrim(display_name) <> '' AND char_length(display_name) <= 256),
    active        BOOLEAN NOT NULL DEFAULT TRUE,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (realm_id, id),
    UNIQUE (realm_id, display_name)
);

CREATE TABLE scim_group_members (
    realm_id    TEXT NOT NULL,
    group_id    UUID NOT NULL,
    subject_id  UUID NOT NULL,
    added_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    removed_at  TIMESTAMPTZ,
    PRIMARY KEY (realm_id, group_id, subject_id),
    FOREIGN KEY (realm_id, group_id) REFERENCES scim_groups (realm_id, id) ON DELETE CASCADE,
    FOREIGN KEY (realm_id, subject_id) REFERENCES subjects (realm_id, sub) ON DELETE CASCADE
);
CREATE INDEX scim_group_members_subject_idx ON scim_group_members (realm_id, subject_id);

-- Fixed-window attempt counters shared by every replica, one row per bucket and reused.
-- `bucket_key` names what is limited; an address or account name goes in as a digest.
CREATE TABLE auth_rate_limit_buckets (
    realm_id       TEXT NOT NULL REFERENCES realms (realm_id) ON DELETE CASCADE,
    bucket_key     TEXT NOT NULL CHECK (char_length(bucket_key) BETWEEN 1 AND 512),
    window_start   TIMESTAMPTZ NOT NULL DEFAULT now(),
    count          INT NOT NULL CHECK (count >= 0),
    blocked_until  TIMESTAMPTZ,
    updated_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (realm_id, bucket_key)
);

ALTER TABLE ephemeral_state_entries ENABLE ROW LEVEL SECURITY, FORCE ROW LEVEL SECURITY;
CREATE POLICY realm_isolation ON ephemeral_state_entries
    USING (realm_id = app_realm_id()) WITH CHECK (realm_id = app_realm_id());
ALTER TABLE realm_signing_keys ENABLE ROW LEVEL SECURITY, FORCE ROW LEVEL SECURITY;
CREATE POLICY realm_isolation ON realm_signing_keys
    USING (realm_id = app_realm_id()) WITH CHECK (realm_id = app_realm_id());
ALTER TABLE organizations ENABLE ROW LEVEL SECURITY, FORCE ROW LEVEL SECURITY;
CREATE POLICY realm_isolation ON organizations
    USING (realm_id = app_realm_id()) WITH CHECK (realm_id = app_realm_id());
ALTER TABLE organization_domains ENABLE ROW LEVEL SECURITY, FORCE ROW LEVEL SECURITY;
CREATE POLICY realm_isolation ON organization_domains
    USING (realm_id = app_realm_id()) WITH CHECK (realm_id = app_realm_id());
ALTER TABLE organization_memberships ENABLE ROW LEVEL SECURITY, FORCE ROW LEVEL SECURITY;
CREATE POLICY realm_isolation ON organization_memberships
    USING (realm_id = app_realm_id()) WITH CHECK (realm_id = app_realm_id());
ALTER TABLE scim_groups ENABLE ROW LEVEL SECURITY, FORCE ROW LEVEL SECURITY;
CREATE POLICY realm_isolation ON scim_groups
    USING (realm_id = app_realm_id()) WITH CHECK (realm_id = app_realm_id());
ALTER TABLE scim_group_members ENABLE ROW LEVEL SECURITY, FORCE ROW LEVEL SECURITY;
CREATE POLICY realm_isolation ON scim_group_members
    USING (realm_id = app_realm_id()) WITH CHECK (realm_id = app_realm_id());
ALTER TABLE auth_rate_limit_buckets ENABLE ROW LEVEL SECURITY, FORCE ROW LEVEL SECURITY;
CREATE POLICY realm_isolation ON auth_rate_limit_buckets
    USING (realm_id = app_realm_id()) WITH CHECK (realm_id = app_realm_id());

-- Pruning cannot make a spent or live key usable again: only what has expired can go.
CREATE POLICY delete_expired_only ON ephemeral_state_entries
    AS RESTRICTIVE FOR DELETE
    USING (expires_at <= now());

REVOKE ALL ON
    ephemeral_state_entries, realm_signing_keys, organizations, organization_domains,
    organization_memberships, scim_groups, scim_group_members, auth_rate_limit_buckets
FROM PUBLIC, rustsso_app, rustsso_realm_admin, rustsso_legal_hold;

GRANT SELECT, INSERT, UPDATE ON
    ephemeral_state_entries, realm_signing_keys, organizations, organization_domains,
    organization_memberships, scim_groups, scim_group_members, auth_rate_limit_buckets
TO rustsso_app;
GRANT DELETE ON ephemeral_state_entries, organization_domains TO rustsso_app;
