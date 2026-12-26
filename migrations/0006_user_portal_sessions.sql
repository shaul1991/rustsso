-- End-user portal (`/auth/v1/*`, `/account/v1/*`, off unless a deployment mounts it).
--
-- `user_portal_sessions`: one row per sign-in. The cookie is an opaque random token and only
-- its SHA-256 is stored, like the SHA-256 of the session's CSRF token, so a copy of this
-- table signs nobody in. A session of a subject with TOTP starts as `mfa_pending`; the second
-- factor revokes that row and inserts a new `active` one, so the token that was issued before
-- the second factor never becomes a signed-in one. `session_version` is the subject's at
-- sign-in: a recovery, sign-out-everywhere or erasure moves the subject past it.
CREATE TABLE user_portal_sessions (
    id                  UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    realm_id            TEXT NOT NULL REFERENCES realms (realm_id) ON DELETE CASCADE,
    subject_id          UUID NOT NULL,
    token_hash          BYTEA NOT NULL UNIQUE CHECK (octet_length(token_hash) = 32),
    csrf_token_hash     BYTEA NOT NULL CHECK (octet_length(csrf_token_hash) = 32),
    state               TEXT NOT NULL CHECK (state IN ('mfa_pending', 'active', 'revoked')),
    session_version     BIGINT NOT NULL CHECK (session_version >= 1),
    mfa_verified_at     TIMESTAMPTZ,
    -- The last passkey assertion with user verification.
    uv_verified_at      TIMESTAMPTZ NOT NULL,
    user_agent_summary  TEXT CHECK (char_length(user_agent_summary) <= 128),
    created_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_seen_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at          TIMESTAMPTZ NOT NULL,
    revoked_at          TIMESTAMPTZ,
    FOREIGN KEY (realm_id, subject_id) REFERENCES subjects (realm_id, sub) ON DELETE CASCADE,
    CHECK (expires_at > created_at),
    CONSTRAINT user_portal_sessions_revoked_state
        CHECK ((state = 'revoked') = (revoked_at IS NOT NULL))
);
CREATE INDEX user_portal_sessions_realm_subject_idx ON user_portal_sessions (realm_id, subject_id);

-- Invitations of a realm whose sign-up is `invite_only`. Only the SHA-256 of a code is
-- stored. A code is spent by `use_count = use_count + 1 WHERE use_count < max_uses`, one
-- statement, so two sign-ups racing for the last use cannot both get it.
CREATE TABLE realm_signup_invites (
    id             UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    realm_id       TEXT NOT NULL REFERENCES realms (realm_id) ON DELETE CASCADE,
    code_hash      BYTEA NOT NULL UNIQUE CHECK (octet_length(code_hash) = 32),
    -- NULL: anybody who holds the code. Otherwise that address only (compared in lower case).
    allowed_email  TEXT CHECK (allowed_email = lower(allowed_email) AND allowed_email <> ''),
    max_uses       INT NOT NULL DEFAULT 1 CHECK (max_uses > 0),
    use_count      INT NOT NULL DEFAULT 0 CHECK (use_count >= 0 AND use_count <= max_uses),
    expires_at     TIMESTAMPTZ NOT NULL,
    revoked_at     TIMESTAMPTZ,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX realm_signup_invites_realm_idx ON realm_signup_invites (realm_id);

ALTER TABLE user_portal_sessions ENABLE ROW LEVEL SECURITY;
ALTER TABLE user_portal_sessions FORCE ROW LEVEL SECURITY;
CREATE POLICY realm_isolation ON user_portal_sessions
    USING (realm_id = app_realm_id())
    WITH CHECK (realm_id = app_realm_id());

ALTER TABLE realm_signup_invites ENABLE ROW LEVEL SECURITY;
ALTER TABLE realm_signup_invites FORCE ROW LEVEL SECURITY;
CREATE POLICY realm_isolation ON realm_signup_invites
    USING (realm_id = app_realm_id())
    WITH CHECK (realm_id = app_realm_id());

-- Only the request-handling role serves the portal. A session is revoked and an invitation
-- spent or revoked by an UPDATE; the server deletes neither.
REVOKE ALL ON user_portal_sessions FROM PUBLIC, rustsso_app, rustsso_realm_admin, rustsso_legal_hold;
REVOKE ALL ON realm_signup_invites FROM PUBLIC, rustsso_app, rustsso_realm_admin, rustsso_legal_hold;
GRANT SELECT, INSERT, UPDATE ON user_portal_sessions TO rustsso_app;
GRANT SELECT, INSERT, UPDATE ON realm_signup_invites TO rustsso_app;
