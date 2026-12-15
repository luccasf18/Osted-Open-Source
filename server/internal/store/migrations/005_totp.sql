-- Two-step sign-in with an authenticator app (TOTP, RFC 6238).
-- The secret is stored encrypted (AES-GCM with a key derived from the server's
-- password pepper), so a copy of the database alone does not give the codes.
ALTER TABLE users ADD COLUMN totp_secret bytea, ADD COLUMN totp_enabled_at timestamptz;

-- One-time codes for when the phone is lost. Only an HMAC of each code is kept.
CREATE TABLE recovery_codes (
    user_id   uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    code_hash bytea NOT NULL,
    used_at   timestamptz,
    PRIMARY KEY (user_id, code_hash)
);

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'osted_app') THEN
        GRANT SELECT, INSERT, UPDATE, DELETE ON recovery_codes TO osted_app;
    END IF;
END $$;
