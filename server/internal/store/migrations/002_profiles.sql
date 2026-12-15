-- User profiles: avatar, personal accent colour, bio and status.
ALTER TABLE users
    ADD COLUMN avatar_hash text,
    ADD COLUMN accent smallint NOT NULL DEFAULT 0 CHECK (accent BETWEEN 0 AND 7),
    ADD COLUMN bio text NOT NULL DEFAULT '',
    ADD COLUMN status text NOT NULL DEFAULT '';

-- Avatars are stored already re-encoded (256x256 PNG, no metadata), never as uploaded.
CREATE TABLE avatars (
    user_id     uuid PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    hash        text NOT NULL,
    data        bytea NOT NULL,
    updated_at  timestamptz NOT NULL DEFAULT now()
);

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'osted_app') THEN
        GRANT SELECT, INSERT, UPDATE, DELETE ON avatars TO osted_app;
    END IF;
END $$;
