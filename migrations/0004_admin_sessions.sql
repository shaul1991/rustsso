-- Workforce admin console sessions (`/admin/v1/*`, off unless a deployment opts in).
--
-- A session is an opaque random token in a cookie. Only its SHA-256 is stored, so a copy of
-- this table signs nobody in. `session_version` is the subject's when the passkey assertion
-- was verified: the session is dead as soon as the subject moves past it.
CREATE TABLE admin_sessions (
    session_id       UUID PRIMARY KEY,
    realm_id         TEXT NOT NULL REFERENCES realms (realm_id),
    sub              UUID NOT NULL,
    token_sha256     BYTEA NOT NULL UNIQUE CHECK (octet_length(token_sha256) = 32),
    session_version  BIGINT NOT NULL CHECK (session_version >= 1),
    auth_time        TIMESTAMPTZ NOT NULL,
    -- The last assertion with user verification; sensitive mutations ask how old it is.
    uv_verified_at   TIMESTAMPTZ NOT NULL,
    created_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at       TIMESTAMPTZ NOT NULL,
    revoked_at       TIMESTAMPTZ,
    FOREIGN KEY (realm_id, sub) REFERENCES subjects (realm_id, sub),
    CHECK (expires_at > created_at)
);
CREATE INDEX admin_sessions_realm_sub_idx ON admin_sessions (realm_id, sub);

ALTER TABLE admin_sessions ENABLE ROW LEVEL SECURITY;
ALTER TABLE admin_sessions FORCE ROW LEVEL SECURITY;
CREATE POLICY realm_isolation ON admin_sessions
    USING (realm_id = app_realm_id())
    WITH CHECK (realm_id = app_realm_id());

-- The public request-handling role never sees a session: the admin API reads its
-- authority across tenants, which only rustsso_realm_admin can. Sessions are revoked by an
-- UPDATE and never deleted by the server.
REVOKE ALL ON admin_sessions FROM PUBLIC, rustsso_app, rustsso_realm_admin, rustsso_legal_hold;
GRANT SELECT, INSERT, UPDATE ON admin_sessions TO rustsso_realm_admin;
