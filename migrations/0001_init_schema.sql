-- rustsso M0 unified schema (PostgreSQL 16): every table needed by REQ-01..REQ-12.
--
-- Conventions
--   * Every point in time is TIMESTAMPTZ (stored in UTC). No DATE / TIMESTAMP columns.
--   * Rows that belong to a realm carry realm_id, and child rows reference their parent
--     through a composite key that includes realm_id. A row can therefore never point at a
--     subject, tenant or client of another realm, even though foreign-key checks themselves
--     are not subject to row-level security.
--   * Row-level security, roles, grants and the append-only triggers live in
--     0002_forced_rls_and_audit_worm.sql.

-- ---------------------------------------------------------------------------------------
-- (1) Realms, subjects, login identities, verification claims, consent  (REQ-01, REQ-11)
-- ---------------------------------------------------------------------------------------

CREATE TABLE realms (
    realm_id              TEXT PRIMARY KEY CHECK (realm_id ~ '^[a-z][a-z0-9_-]{0,62}$'),
    kind                  TEXT NOT NULL CHECK (kind IN ('workforce_admin', 'ecosystem')),
    mfa_policy            TEXT NOT NULL CHECK (mfa_policy IN ('required_passkey', 'optional_step_up')),
    session_idle_sec      INT  NOT NULL CHECK (session_idle_sec > 0),
    -- OPA-04: automatic account merge by e-mail is never allowed.
    prevent_email_merge   BOOLEAN NOT NULL DEFAULT TRUE CHECK (prevent_email_merge),
    allow_self_recovery   BOOLEAN NOT NULL DEFAULT FALSE,
    impersonation_max_sec INT  NOT NULL DEFAULT 900 CHECK (impersonation_max_sec > 0),
    sms_daily_cap         INT  NOT NULL DEFAULT 0 CHECK (sms_daily_cap >= 0),
    created_at            TIMESTAMPTZ NOT NULL DEFAULT now(),
    -- OPA-06: the workforce admin realm cannot relax MFA, self-recovery or impersonation TTL.
    CONSTRAINT realms_admin_hardening CHECK (
        kind <> 'workforce_admin'
        OR (mfa_policy = 'required_passkey' AND NOT allow_self_recovery AND impersonation_max_sec <= 900)
    )
);

-- Immutable user identifier (sub). No e-mail, phone number or name is stored here.
CREATE TABLE subjects (
    sub               UUID PRIMARY KEY,
    realm_id          TEXT NOT NULL REFERENCES realms (realm_id),
    status            TEXT NOT NULL CHECK (status IN ('active', 'suspended', 'deleted')),
    home_region       TEXT NOT NULL CHECK (home_region IN ('KR', 'JP', 'EU', 'US')),
    declared_country  TEXT NOT NULL CHECK (declared_country ~ '^[A-Z]{2}$'),
    locale            TEXT NOT NULL DEFAULT 'ko-KR' CHECK (locale <> ''),
    session_version   BIGINT NOT NULL DEFAULT 1 CHECK (session_version >= 1),
    created_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    deleted_at        TIMESTAMPTZ,
    CONSTRAINT subjects_realm_sub_key UNIQUE (realm_id, sub),
    CONSTRAINT subjects_deleted_state CHECK ((status = 'deleted') = (deleted_at IS NOT NULL))
);

-- Login methods, 1:N per subject. (provider, provider_sub) is the identity; e-mail is not.
CREATE TABLE identities (
    identity_id       UUID PRIMARY KEY,
    realm_id          TEXT NOT NULL REFERENCES realms (realm_id),
    sub               UUID NOT NULL,
    provider          TEXT NOT NULL CHECK (
        provider ~ '^(passkey|password|google|apple|kakao|naver|line|b2b_oidc:.+|b2b_saml:.+)$'
    ),
    provider_sub      TEXT NOT NULL CHECK (provider_sub <> ''),
    email_hash        BYTEA,
    email_verified    BOOLEAN NOT NULL DEFAULT FALSE,
    password_hash     TEXT CHECK (password_hash LIKE '$argon2id$%'),
    linked_explicitly BOOLEAN NOT NULL DEFAULT FALSE,
    created_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (realm_id, provider, provider_sub),
    FOREIGN KEY (realm_id, sub) REFERENCES subjects (realm_id, sub),
    CONSTRAINT identities_password_hash_only_for_password
        CHECK ((provider = 'password') = (password_hash IS NOT NULL))
);
CREATE INDEX identities_realm_sub_idx ON identities (realm_id, sub);
CREATE INDEX identities_realm_email_hash_idx ON identities (realm_id, email_hash)
    WHERE email_hash IS NOT NULL;

-- Optional per-country verified attributes (Korean CI/DI, global IDV), kept apart from sub.
CREATE TABLE verification_claims (
    claim_id          UUID PRIMARY KEY,
    realm_id          TEXT NOT NULL REFERENCES realms (realm_id),
    sub               UUID NOT NULL,
    claim_type        TEXT NOT NULL CHECK (claim_type IN ('kr_ci', 'kr_di', 'global_idv', 'age_verified')),
    claim_hash        BYTEA NOT NULL CHECK (octet_length(claim_hash) > 0),
    country_code      TEXT NOT NULL CHECK (country_code ~ '^[A-Z]{2}$'),
    verified_at       TIMESTAMPTZ NOT NULL,
    expires_at        TIMESTAMPTZ,
    UNIQUE (realm_id, claim_type, claim_hash),
    FOREIGN KEY (realm_id, sub) REFERENCES subjects (realm_id, sub),
    CHECK (expires_at IS NULL OR expires_at > verified_at)
);
CREATE INDEX verification_claims_realm_sub_idx ON verification_claims (realm_id, sub);

-- Terms / age-gate / transfer consent history.
CREATE TABLE consent_records (
    consent_id        UUID PRIMARY KEY,
    realm_id          TEXT NOT NULL REFERENCES realms (realm_id),
    sub               UUID NOT NULL,
    -- NULL: platform-wide terms. Not a foreign key: consent history outlives a removed client.
    client_id         TEXT CHECK (client_id <> ''),
    country_code      TEXT NOT NULL CHECK (country_code ~ '^[A-Z]{2}$'),
    consent_kind      TEXT NOT NULL CHECK (
        consent_kind IN ('terms', 'privacy', 'age_gate', 'cross_border_transfer', 'third_party_oauth')
    ),
    version           TEXT NOT NULL CHECK (version <> ''),
    scopes            TEXT[] NOT NULL DEFAULT '{}',
    granted_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    revoked_at        TIMESTAMPTZ,
    FOREIGN KEY (realm_id, sub) REFERENCES subjects (realm_id, sub),
    CHECK (revoked_at IS NULL OR revoked_at >= granted_at)
);
CREATE INDEX consent_records_realm_sub_kind_idx ON consent_records (realm_id, sub, consent_kind);
CREATE INDEX consent_records_realm_client_idx ON consent_records (realm_id, client_id)
    WHERE client_id IS NOT NULL;

-- ---------------------------------------------------------------------------------------
-- (2) PII separation (crypto-shredding), legal-hold vault, passkeys, recovery  (REQ-05)
-- ---------------------------------------------------------------------------------------

-- Per-subject data encryption key. Shredding empties wrapped_dek and stamps shredded_at; the
-- row stays so that the subject can never be given a fresh key for the old ciphertext.
CREATE TABLE pii_encryption_keys (
    sub               UUID PRIMARY KEY,
    realm_id          TEXT NOT NULL REFERENCES realms (realm_id),
    wrapped_dek       BYTEA NOT NULL,
    shredded_at       TIMESTAMPTZ,
    FOREIGN KEY (realm_id, sub) REFERENCES subjects (realm_id, sub),
    CONSTRAINT pii_encryption_keys_shred_state
        CHECK ((shredded_at IS NULL) = (octet_length(wrapped_dek) > 0))
);

CREATE TABLE pii_vault (
    sub               UUID PRIMARY KEY REFERENCES pii_encryption_keys (sub),
    realm_id          TEXT NOT NULL REFERENCES realms (realm_id),
    encrypted_payload BYTEA NOT NULL CHECK (octet_length(encrypted_payload) >= 16),
    nonce             BYTEA NOT NULL CHECK (octet_length(nonce) >= 12),
    updated_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    FOREIGN KEY (realm_id, sub) REFERENCES subjects (realm_id, sub)
);

-- Statutory retention only. Deliberately has no foreign key to subjects: the record must
-- survive account deletion. The application role gets no privilege on this table (see 0002).
CREATE TABLE legal_hold_vault (
    hold_id           UUID PRIMARY KEY,
    sub               UUID NOT NULL,
    jurisdiction      TEXT NOT NULL CHECK (jurisdiction IN ('KR', 'EU', 'US', 'JP')),
    legal_basis       TEXT NOT NULL CHECK (legal_basis <> ''),
    encrypted_record  BYTEA NOT NULL CHECK (octet_length(encrypted_record) > 0),
    retain_until      TIMESTAMPTZ NOT NULL,
    created_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    CHECK (retain_until > created_at)
);
CREATE INDEX legal_hold_vault_sub_idx ON legal_hold_vault (sub);
CREATE INDEX legal_hold_vault_retain_until_idx ON legal_hold_vault (retain_until);

CREATE TABLE webauthn_credentials (
    credential_id     BYTEA PRIMARY KEY CHECK (octet_length(credential_id) > 0),
    realm_id          TEXT NOT NULL REFERENCES realms (realm_id),
    sub               UUID NOT NULL,
    passkey_json      JSONB NOT NULL CHECK (jsonb_typeof(passkey_json) = 'object'),
    uv_verified       BOOLEAN NOT NULL DEFAULT TRUE,
    device_label      TEXT NOT NULL DEFAULT '',
    created_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_used_at      TIMESTAMPTZ,
    FOREIGN KEY (realm_id, sub) REFERENCES subjects (realm_id, sub)
);
CREATE INDEX webauthn_credentials_realm_sub_idx ON webauthn_credentials (realm_id, sub);

CREATE TABLE recovery_codes (
    code_id           UUID PRIMARY KEY,
    realm_id          TEXT NOT NULL REFERENCES realms (realm_id),
    sub               UUID NOT NULL,
    code_hash         BYTEA NOT NULL CHECK (octet_length(code_hash) > 0),
    used_at           TIMESTAMPTZ,
    UNIQUE (realm_id, sub, code_hash),
    FOREIGN KEY (realm_id, sub) REFERENCES subjects (realm_id, sub)
);

-- High-risk action lock after an account recovery (24-72h).
CREATE TABLE recovery_cooldowns (
    cooldown_id       UUID PRIMARY KEY,
    realm_id          TEXT NOT NULL REFERENCES realms (realm_id),
    sub               UUID NOT NULL,
    reason            TEXT NOT NULL CHECK (reason IN ('account_recovery', 'dual_control_admin_recovery')),
    approver_subs     UUID[] NOT NULL DEFAULT '{}',
    locked_until      TIMESTAMPTZ NOT NULL,
    created_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    FOREIGN KEY (realm_id, sub) REFERENCES subjects (realm_id, sub),
    CHECK (locked_until > created_at),
    CONSTRAINT recovery_cooldowns_no_self_approval CHECK (NOT (sub = ANY (approver_subs))),
    CONSTRAINT recovery_cooldowns_dual_control
        CHECK (reason <> 'dual_control_admin_recovery' OR cardinality(approver_subs) >= 2)
);
CREATE INDEX recovery_cooldowns_realm_sub_locked_idx
    ON recovery_cooldowns (realm_id, sub, locked_until);

-- ---------------------------------------------------------------------------------------
-- (3) Clients, JWKS, refresh families, impersonation, pairwise subs
--     (REQ-02, REQ-04, REQ-06, REQ-10)
-- ---------------------------------------------------------------------------------------

-- Reconciled from the Git declaration (apps/*.yaml); not edited by hand.
CREATE TABLE clients (
    client_id              TEXT PRIMARY KEY CHECK (client_id <> ''),
    realm_id               TEXT NOT NULL REFERENCES realms (realm_id),
    tier                   TEXT NOT NULL CHECK (tier IN ('first_party', 'third_party_untrusted')),
    audience               TEXT NOT NULL UNIQUE CHECK (audience <> ''),
    redirect_uris          TEXT[] NOT NULL,
    backchannel_logout_uri TEXT,
    allowed_scopes         TEXT[] NOT NULL,
    allowed_exchange_auds  TEXT[] NOT NULL DEFAULT '{}',
    pairwise_sector        TEXT CHECK (pairwise_sector <> ''),
    region_policy_json     JSONB NOT NULL DEFAULT '{}' CHECK (jsonb_typeof(region_policy_json) = 'object'),
    auth_methods           TEXT[] NOT NULL,
    verification_rules     JSONB NOT NULL DEFAULT '{}' CHECK (jsonb_typeof(verification_rules) = 'object'),
    -- OPA-05: access tokens live at most 15 minutes.
    access_ttl_sec         INT NOT NULL DEFAULT 300 CHECK (access_ttl_sec BETWEEN 1 AND 900),
    config_sha256          TEXT NOT NULL CHECK (config_sha256 ~ '^[0-9a-f]{64}$'),
    updated_at             TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT clients_realm_client_key UNIQUE (realm_id, client_id),
    -- OPA-10: an untrusted third-party client always gets pairwise subject identifiers.
    CONSTRAINT clients_third_party_pairwise
        CHECK (tier <> 'third_party_untrusted' OR pairwise_sector IS NOT NULL)
);

CREATE TABLE jwks_keys (
    kid               TEXT PRIMARY KEY CHECK (kid <> ''),
    realm_id          TEXT NOT NULL REFERENCES realms (realm_id),
    alg               TEXT NOT NULL CHECK (alg IN ('EdDSA', 'ES256')),
    public_jwk        JSONB NOT NULL CHECK (jsonb_typeof(public_jwk) = 'object'),
    -- KMS / secret-manager reference. Private key material is never stored here.
    private_key_ref   TEXT NOT NULL CHECK (private_key_ref <> ''),
    state             TEXT NOT NULL CHECK (state IN ('staged', 'active', 'retiring', 'retired')),
    activated_at      TIMESTAMPTZ,
    retire_after      TIMESTAMPTZ,
    created_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT jwks_keys_activated_state CHECK (state = 'staged' OR activated_at IS NOT NULL)
);
CREATE INDEX jwks_keys_realm_state_idx ON jwks_keys (realm_id, state);
-- Exactly one signing key per realm and algorithm at any time.
CREATE UNIQUE INDEX jwks_keys_one_active_idx ON jwks_keys (realm_id, alg) WHERE state = 'active';

CREATE TABLE refresh_token_families (
    family_id          UUID PRIMARY KEY,
    realm_id           TEXT NOT NULL REFERENCES realms (realm_id),
    sub                UUID NOT NULL,
    client_id          TEXT NOT NULL,
    current_token_hash BYTEA NOT NULL UNIQUE CHECK (octet_length(current_token_hash) > 0),
    prev_token_hash    BYTEA,
    revoked            BOOLEAN NOT NULL DEFAULT FALSE,
    revoke_reason      TEXT,
    expires_at         TIMESTAMPTZ NOT NULL,
    created_at         TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at         TIMESTAMPTZ NOT NULL DEFAULT now(),
    FOREIGN KEY (realm_id, sub) REFERENCES subjects (realm_id, sub),
    FOREIGN KEY (realm_id, client_id) REFERENCES clients (realm_id, client_id),
    CHECK (expires_at > created_at),
    CONSTRAINT refresh_token_families_revoke_reason CHECK (revoked OR revoke_reason IS NULL)
);
CREATE INDEX refresh_token_families_realm_sub_idx ON refresh_token_families (realm_id, sub);
CREATE INDEX refresh_token_families_realm_client_idx ON refresh_token_families (realm_id, client_id);
-- Reuse detection looks a presented token up by its previous-generation hash.
CREATE INDEX refresh_token_families_prev_hash_idx ON refresh_token_families (prev_token_hash)
    WHERE prev_token_hash IS NOT NULL;

-- Cross-realm by design: an operator of realm_id (the admin realm) acts on a subject of
-- target_realm_id. The row belongs to the operator's realm; the target realm may only read it.
CREATE TABLE impersonation_sessions (
    imp_id            UUID PRIMARY KEY,
    realm_id          TEXT NOT NULL REFERENCES realms (realm_id),
    actor_sub         UUID NOT NULL,
    target_realm_id   TEXT NOT NULL REFERENCES realms (realm_id),
    target_sub        UUID NOT NULL,
    ticket_reason     TEXT NOT NULL CHECK (btrim(ticket_reason) <> ''),
    read_only         BOOLEAN NOT NULL DEFAULT TRUE,
    expires_at        TIMESTAMPTZ NOT NULL,
    revoked_at        TIMESTAMPTZ,
    created_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    FOREIGN KEY (realm_id, actor_sub) REFERENCES subjects (realm_id, sub),
    FOREIGN KEY (target_realm_id, target_sub) REFERENCES subjects (realm_id, sub),
    CHECK (actor_sub <> target_sub),
    -- At most 15 minutes, no refresh.
    CONSTRAINT impersonation_sessions_max_15m
        CHECK (expires_at > created_at AND expires_at <= created_at + INTERVAL '15 minutes')
);
CREATE INDEX impersonation_sessions_actor_idx ON impersonation_sessions (realm_id, actor_sub, created_at);
CREATE INDEX impersonation_sessions_target_idx ON impersonation_sessions (target_realm_id, target_sub, created_at);

CREATE TABLE pairwise_subject_map (
    realm_id          TEXT NOT NULL REFERENCES realms (realm_id),
    sector_id         TEXT NOT NULL CHECK (sector_id <> ''),
    sub               UUID NOT NULL,
    pairwise_sub      TEXT NOT NULL CHECK (pairwise_sub <> ''),
    PRIMARY KEY (realm_id, sector_id, sub),
    UNIQUE (realm_id, sector_id, pairwise_sub),
    FOREIGN KEY (realm_id, sub) REFERENCES subjects (realm_id, sub)
);

-- ---------------------------------------------------------------------------------------
-- (4) Tenants, delegated admin, NHI, legacy API keys, federation, HITL, audit
--     (REQ-07, REQ-08, REQ-09, REQ-10, REQ-12)
-- ---------------------------------------------------------------------------------------

CREATE TABLE tenants (
    tenant_id         UUID PRIMARY KEY,
    realm_id          TEXT NOT NULL REFERENCES realms (realm_id),
    kind              TEXT NOT NULL CHECK (kind IN ('seller_org', 'b2b_partner', 'internal_unit')),
    home_region       TEXT NOT NULL CHECK (home_region IN ('KR', 'JP', 'EU', 'US')),
    status            TEXT NOT NULL CHECK (status IN ('active', 'suspended')),
    created_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT tenants_realm_tenant_key UNIQUE (realm_id, tenant_id)
);

-- One subject may hold roles in several tenants at once.
CREATE TABLE tenant_memberships (
    membership_id     UUID PRIMARY KEY,
    realm_id          TEXT NOT NULL REFERENCES realms (realm_id),
    tenant_id         UUID NOT NULL,
    sub               UUID NOT NULL,
    app_id            TEXT NOT NULL CHECK (app_id <> ''),
    role_key          TEXT NOT NULL CHECK (role_key <> ''),
    permissions       TEXT[] NOT NULL,
    granted_by_sub    UUID NOT NULL,
    revoked_at        TIMESTAMPTZ,
    created_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    FOREIGN KEY (realm_id, tenant_id) REFERENCES tenants (realm_id, tenant_id),
    FOREIGN KEY (realm_id, sub) REFERENCES subjects (realm_id, sub),
    CHECK (revoked_at IS NULL OR revoked_at >= created_at)
);
CREATE INDEX tenant_memberships_realm_tenant_idx ON tenant_memberships (realm_id, tenant_id);
CREATE INDEX tenant_memberships_realm_sub_idx ON tenant_memberships (realm_id, sub);
CREATE UNIQUE INDEX tenant_memberships_one_live_grant_idx
    ON tenant_memberships (tenant_id, sub, app_id, role_key) WHERE revoked_at IS NULL;

-- Non-human identities: an owner and an expiry are mandatory (orphan keys get reclaimed).
CREATE TABLE nhi_principals (
    nhi_id            UUID PRIMARY KEY,
    realm_id          TEXT NOT NULL REFERENCES realms (realm_id),
    kind              TEXT NOT NULL CHECK (kind IN ('m2m_client', 'workload_oidc', 'ai_agent')),
    name              TEXT NOT NULL CHECK (name <> ''),
    owner_sub         UUID NOT NULL,
    allowed_scopes    TEXT[] NOT NULL,
    allowed_audiences TEXT[] NOT NULL,
    trust_issuer      TEXT,
    trust_subject_pat TEXT,
    expires_at        TIMESTAMPTZ NOT NULL,
    last_used_at      TIMESTAMPTZ,
    revoked_at        TIMESTAMPTZ,
    created_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (realm_id, name),
    CONSTRAINT nhi_principals_realm_nhi_key UNIQUE (realm_id, nhi_id),
    FOREIGN KEY (realm_id, owner_sub) REFERENCES subjects (realm_id, sub),
    -- OPA-08: a non-human identity lives at most 365 days.
    CONSTRAINT nhi_principals_max_lifetime
        CHECK (expires_at > created_at AND expires_at <= created_at + INTERVAL '365 days'),
    CONSTRAINT nhi_principals_workload_trust CHECK (
        kind <> 'workload_oidc' OR (trust_issuer IS NOT NULL AND trust_subject_pat IS NOT NULL)
    )
);
CREATE INDEX nhi_principals_realm_owner_idx ON nhi_principals (realm_id, owner_sub);
CREATE INDEX nhi_principals_expires_at_idx ON nhi_principals (expires_at) WHERE revoked_at IS NULL;

-- Inbound legacy API keys for the strangler migration. A sunset date is mandatory.
CREATE TABLE legacy_api_keys (
    key_id            UUID PRIMARY KEY,
    realm_id          TEXT NOT NULL REFERENCES realms (realm_id),
    client_id         TEXT NOT NULL,
    -- NULL: a realm-level key. Otherwise the key is visible to that tenant only.
    tenant_id         UUID,
    mapped_sub        UUID,
    mapped_nhi_id     UUID,
    key_hash          BYTEA NOT NULL UNIQUE CHECK (octet_length(key_hash) > 0),
    scopes            TEXT[] NOT NULL,
    sunset_at         TIMESTAMPTZ NOT NULL,
    last_used_at      TIMESTAMPTZ,
    revoked_at        TIMESTAMPTZ,
    FOREIGN KEY (realm_id, client_id) REFERENCES clients (realm_id, client_id),
    FOREIGN KEY (realm_id, tenant_id) REFERENCES tenants (realm_id, tenant_id),
    FOREIGN KEY (realm_id, mapped_sub) REFERENCES subjects (realm_id, sub),
    FOREIGN KEY (realm_id, mapped_nhi_id) REFERENCES nhi_principals (realm_id, nhi_id),
    -- A key stands in for exactly one principal: a person or a non-human identity.
    CONSTRAINT legacy_api_keys_one_principal CHECK (num_nonnulls(mapped_sub, mapped_nhi_id) = 1)
);
CREATE INDEX legacy_api_keys_client_idx ON legacy_api_keys (realm_id, client_id);
CREATE INDEX legacy_api_keys_sunset_at_idx ON legacy_api_keys (sunset_at) WHERE revoked_at IS NULL;

-- External B2B IdP federation + SCIM.
CREATE TABLE federated_idps (
    fed_id            TEXT PRIMARY KEY CHECK (fed_id <> ''),
    realm_id          TEXT NOT NULL REFERENCES realms (realm_id),
    tenant_id         UUID NOT NULL,
    protocol          TEXT NOT NULL CHECK (protocol IN ('oidc', 'saml2')),
    issuer_url        TEXT NOT NULL CHECK (issuer_url ~ '^https://'),
    config_json       JSONB NOT NULL CHECK (jsonb_typeof(config_json) = 'object'),
    scim_enabled      BOOLEAN NOT NULL DEFAULT FALSE,
    config_sha256     TEXT NOT NULL CHECK (config_sha256 ~ '^[0-9a-f]{64}$'),
    FOREIGN KEY (realm_id, tenant_id) REFERENCES tenants (realm_id, tenant_id)
);
CREATE INDEX federated_idps_realm_tenant_idx ON federated_idps (realm_id, tenant_id);

-- Human-in-the-loop approval inbox.
CREATE TABLE hitl_approval_requests (
    request_id        UUID PRIMARY KEY,
    realm_id          TEXT NOT NULL REFERENCES realms (realm_id),
    action_kind       TEXT NOT NULL CHECK (
        action_kind IN ('impersonate', 'jwks_retire', 'policy_apply', 'admin_recovery', 'bulk_revoke')
    ),
    requested_by      TEXT NOT NULL CHECK (requested_by <> ''),
    target_summary    JSONB NOT NULL CHECK (jsonb_typeof(target_summary) = 'object'),
    -- Binds the approval to the exact change that is later executed.
    diff_sha256       TEXT NOT NULL CHECK (diff_sha256 ~ '^[0-9a-f]{64}$'),
    status            TEXT NOT NULL CHECK (status IN ('pending', 'approved', 'rejected', 'expired', 'executed')),
    approved_by_subs  UUID[] NOT NULL DEFAULT '{}',
    expires_at        TIMESTAMPTZ NOT NULL,
    created_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    CHECK (expires_at > created_at),
    CONSTRAINT hitl_approval_requests_has_approver
        CHECK (status NOT IN ('approved', 'executed') OR cardinality(approved_by_subs) >= 1)
);
CREATE INDEX hitl_approval_requests_status_expires_idx ON hitl_approval_requests (realm_id, status, expires_at);

-- Append-only audit log. UPDATE / DELETE / TRUNCATE are rejected by triggers (see 0002).
-- tenant_id / subject_sub are not foreign keys: an audit row never blocks or follows a delete.
-- metadata must not contain raw tokens, cookies, authorization codes or passwords.
CREATE TABLE audit_events (
    event_id          BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    occurred_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    realm_id          TEXT NOT NULL REFERENCES realms (realm_id),
    tenant_id         UUID,
    subject_sub       UUID,
    actor_sub         TEXT,
    auth_method       TEXT NOT NULL CHECK (auth_method <> ''),
    event_type        TEXT NOT NULL CHECK (event_type <> ''),
    outcome           TEXT NOT NULL CHECK (outcome IN ('allow', 'deny', 'error')),
    ip_country        TEXT CHECK (ip_country ~ '^[A-Z]{2}$'),
    metadata          JSONB NOT NULL DEFAULT '{}' CHECK (jsonb_typeof(metadata) = 'object')
);
CREATE INDEX audit_events_realm_time_idx ON audit_events (realm_id, occurred_at DESC);
CREATE INDEX audit_events_realm_subject_time_idx ON audit_events (realm_id, subject_sub, occurred_at DESC)
    WHERE subject_sub IS NOT NULL;
CREATE INDEX audit_events_realm_tenant_time_idx ON audit_events (realm_id, tenant_id, occurred_at DESC)
    WHERE tenant_id IS NOT NULL;

-- ---------------------------------------------------------------------------------------
-- (5) SMS pumping circuit breaker (REQ-11) and GitOps reconcile history (REQ-03)
-- ---------------------------------------------------------------------------------------

-- Per realm, destination country and UTC day. Sending stops once sent_count reaches
-- realms.sms_daily_cap (fail-closed, HTTP 429).
CREATE TABLE sms_rate_buckets (
    realm_id          TEXT NOT NULL REFERENCES realms (realm_id),
    country_code      TEXT NOT NULL CHECK (country_code ~ '^[A-Z]{2}$'),
    bucket_start      TIMESTAMPTZ NOT NULL,
    sent_count        INT NOT NULL DEFAULT 0 CHECK (sent_count >= 0),
    updated_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (realm_id, country_code, bucket_start),
    CONSTRAINT sms_rate_buckets_utc_day CHECK (
        bucket_start = date_trunc('day', bucket_start AT TIME ZONE 'UTC') AT TIME ZONE 'UTC'
    )
);

-- One row per plan/apply of the declared configuration tree; the drift check compares the
-- latest applied fingerprint with the live rows.
CREATE TABLE reconcile_snapshots (
    snapshot_id       UUID PRIMARY KEY,
    source_ref        TEXT NOT NULL CHECK (source_ref <> ''),
    config_sha256     TEXT NOT NULL CHECK (config_sha256 ~ '^[0-9a-f]{64}$'),
    status            TEXT NOT NULL CHECK (status IN ('planned', 'applied', 'failed', 'drifted')),
    summary           JSONB NOT NULL DEFAULT '{}' CHECK (jsonb_typeof(summary) = 'object'),
    applied_by        TEXT NOT NULL CHECK (applied_by <> ''),
    created_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    applied_at        TIMESTAMPTZ,
    CONSTRAINT reconcile_snapshots_applied_state CHECK ((status = 'applied') = (applied_at IS NOT NULL))
);
CREATE INDEX reconcile_snapshots_created_at_idx ON reconcile_snapshots (created_at DESC);
