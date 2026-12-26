-- RFC 6238 TOTP as a second factor (authenticator apps).
--
-- One row per subject. The 20-byte shared secret is stored only as AES-256-GCM ciphertext
-- under the key `key_id` names; realm, subject and key id are bound into the ciphertext as
-- associated data (`sso_webauthn::totp`), so a row copied to another subject or realm does
-- not decrypt. A disabled row keeps no ciphertext at all.
CREATE TABLE totp_enrollments (
    id                 UUID PRIMARY KEY,
    realm_id           TEXT NOT NULL REFERENCES realms (realm_id),
    subject_id         UUID NOT NULL,
    status             TEXT NOT NULL CHECK (status IN ('pending', 'active', 'disabled')),
    secret_ciphertext  BYTEA NOT NULL,
    secret_nonce       BYTEA NOT NULL,
    key_id             TEXT NOT NULL CHECK (key_id <> ''),
    issuer             TEXT NOT NULL CHECK (issuer <> ''),
    account_label      TEXT NOT NULL CHECK (account_label <> ''),
    digits             SMALLINT NOT NULL DEFAULT 6 CHECK (digits = 6),
    period_sec         SMALLINT NOT NULL DEFAULT 30 CHECK (period_sec = 30),
    -- The time step of the last accepted code. A code is accepted only for a later step, so
    -- no code is ever accepted twice.
    last_used_step     BIGINT CHECK (last_used_step >= 0),
    failed_attempts    INTEGER NOT NULL DEFAULT 0 CHECK (failed_attempts >= 0),
    locked_until       TIMESTAMPTZ,
    created_at         TIMESTAMPTZ NOT NULL DEFAULT now(),
    confirmed_at       TIMESTAMPTZ,
    disabled_at        TIMESTAMPTZ,
    updated_at         TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT totp_enrollments_realm_subject_key UNIQUE (realm_id, subject_id),
    FOREIGN KEY (realm_id, subject_id) REFERENCES subjects (realm_id, sub),
    -- ciphertext = 20-byte secret + 16-byte tag, nonce = 96 bits; nothing once disabled.
    CONSTRAINT totp_enrollments_secret_shape CHECK (
        (octet_length(secret_ciphertext), octet_length(secret_nonce))
            = CASE WHEN status = 'disabled' THEN (0, 0) ELSE (36, 12) END
    ),
    CONSTRAINT totp_enrollments_state CHECK (
        (status = 'disabled') = (disabled_at IS NOT NULL)
        AND (status <> 'pending' OR confirmed_at IS NULL)
        -- An active enrolment was confirmed with a code, and that code's step is spent.
        AND (status <> 'active' OR (confirmed_at IS NOT NULL AND last_used_step IS NOT NULL))
    )
);

ALTER TABLE totp_enrollments ENABLE ROW LEVEL SECURITY;
ALTER TABLE totp_enrollments FORCE ROW LEVEL SECURITY;
CREATE POLICY realm_isolation ON totp_enrollments
    USING (realm_id = app_realm_id())
    WITH CHECK (realm_id = app_realm_id());

-- Only the request-handling role verifies codes. A row is disabled by an UPDATE that empties
-- the ciphertext and is never deleted by the server.
REVOKE ALL ON totp_enrollments FROM PUBLIC, rustsso_app, rustsso_realm_admin, rustsso_legal_hold;
GRANT SELECT, INSERT, UPDATE ON totp_enrollments TO rustsso_app;
