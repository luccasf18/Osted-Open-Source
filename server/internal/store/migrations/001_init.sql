-- Osted initial schema.
-- Runs as the database owner. The application connects as the limited role
-- "osted_app", which cannot alter schema and cannot UPDATE/DELETE the audit log.

CREATE TABLE users (
    id             uuid PRIMARY KEY,
    username       text NOT NULL,
    email          text NOT NULL,
    password_hash  text NOT NULL,
    created_at     timestamptz NOT NULL DEFAULT now(),
    disabled_at    timestamptz
);
CREATE UNIQUE INDEX users_email_uq ON users (lower(email));
CREATE UNIQUE INDEX users_username_uq ON users (lower(username));

-- A session is a refresh-token family bound to one device key (DPoP thumbprint).
CREATE TABLE sessions (
    id             uuid PRIMARY KEY,
    user_id        uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    device_jkt     text NOT NULL,
    device_name    text NOT NULL DEFAULT '',
    ip_hash        text NOT NULL DEFAULT '',
    created_at     timestamptz NOT NULL DEFAULT now(),
    last_seen_at   timestamptz NOT NULL DEFAULT now(),
    expires_at     timestamptz NOT NULL,          -- absolute limit
    revoked_at     timestamptz,
    revoke_reason  text
);
CREATE INDEX sessions_user_idx ON sessions (user_id) WHERE revoked_at IS NULL;

-- Only SHA-256 of refresh tokens is stored.
CREATE TABLE refresh_tokens (
    token_hash     bytea PRIMARY KEY,
    session_id     uuid NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
    issued_at      timestamptz NOT NULL DEFAULT now(),
    expires_at     timestamptz NOT NULL,
    consumed_at    timestamptz
);
CREATE INDEX refresh_tokens_session_idx ON refresh_tokens (session_id);

CREATE TABLE guilds (
    id             uuid PRIMARY KEY,
    name           text NOT NULL,
    owner_id       uuid NOT NULL REFERENCES users(id),
    perm_epoch     bigint NOT NULL DEFAULT 0,
    created_at     timestamptz NOT NULL DEFAULT now()
);

-- position 0 is always @everyone; higher position = higher in hierarchy.
CREATE TABLE roles (
    id             uuid PRIMARY KEY,
    guild_id       uuid NOT NULL REFERENCES guilds(id) ON DELETE CASCADE,
    name           text NOT NULL,
    position       integer NOT NULL,
    permissions    bigint NOT NULL DEFAULT 0,
    is_everyone    boolean NOT NULL DEFAULT false
);
CREATE INDEX roles_guild_idx ON roles (guild_id);
CREATE UNIQUE INDEX roles_everyone_uq ON roles (guild_id) WHERE is_everyone;

CREATE TABLE members (
    guild_id       uuid NOT NULL REFERENCES guilds(id) ON DELETE CASCADE,
    user_id        uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    joined_at      timestamptz NOT NULL DEFAULT now(),
    timeout_until  timestamptz,
    PRIMARY KEY (guild_id, user_id)
);
CREATE INDEX members_user_idx ON members (user_id);

CREATE TABLE member_roles (
    guild_id       uuid NOT NULL,
    user_id        uuid NOT NULL,
    role_id        uuid NOT NULL REFERENCES roles(id) ON DELETE CASCADE,
    PRIMARY KEY (guild_id, user_id, role_id),
    FOREIGN KEY (guild_id, user_id) REFERENCES members(guild_id, user_id) ON DELETE CASCADE
);

CREATE TABLE bans (
    guild_id       uuid NOT NULL REFERENCES guilds(id) ON DELETE CASCADE,
    user_id        uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    reason         text NOT NULL DEFAULT '',
    created_at     timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (guild_id, user_id)
);

-- kind: 0 = category, 1 = text, 2 = voice
CREATE TABLE channels (
    id             uuid PRIMARY KEY,
    guild_id       uuid NOT NULL REFERENCES guilds(id) ON DELETE CASCADE,
    parent_id      uuid REFERENCES channels(id) ON DELETE SET NULL,
    kind           smallint NOT NULL CHECK (kind IN (0, 1, 2)),
    name           text NOT NULL,
    position       integer NOT NULL DEFAULT 0,
    synced         boolean NOT NULL DEFAULT true  -- inherit overwrites from parent category
);
CREATE INDEX channels_guild_idx ON channels (guild_id);

-- target_kind: 0 = role, 1 = member
CREATE TABLE overwrites (
    channel_id     uuid NOT NULL REFERENCES channels(id) ON DELETE CASCADE,
    target_kind    smallint NOT NULL CHECK (target_kind IN (0, 1)),
    target_id      uuid NOT NULL,
    allow_bits     bigint NOT NULL DEFAULT 0,
    deny_bits      bigint NOT NULL DEFAULT 0,
    PRIMARY KEY (channel_id, target_kind, target_id)
);

CREATE TABLE messages (
    id                uuid PRIMARY KEY,           -- UUIDv7: time-ordered
    channel_id        uuid NOT NULL REFERENCES channels(id) ON DELETE CASCADE,
    author_id         uuid NOT NULL REFERENCES users(id),
    content           text NOT NULL,
    mention_everyone  boolean NOT NULL DEFAULT false,
    mentions          uuid[] NOT NULL DEFAULT '{}',
    created_at        timestamptz NOT NULL DEFAULT now(),
    edited_at         timestamptz,
    deleted_at        timestamptz
);
CREATE INDEX messages_channel_idx ON messages (channel_id, id DESC);

CREATE TABLE invites (
    code           text PRIMARY KEY,
    guild_id       uuid NOT NULL REFERENCES guilds(id) ON DELETE CASCADE,
    created_by     uuid NOT NULL REFERENCES users(id),
    max_uses       integer NOT NULL DEFAULT 0,    -- 0 = unlimited
    uses           integer NOT NULL DEFAULT 0,
    expires_at     timestamptz NOT NULL
);

-- Append-only, hash-chained audit log.
CREATE TABLE audit_log (
    id             bigserial PRIMARY KEY,
    ts             timestamptz NOT NULL DEFAULT now(),
    guild_id       uuid,
    actor_id       uuid,
    actor_sid      uuid,
    action         text NOT NULL,
    target_kind    text NOT NULL DEFAULT '',
    target_id      text NOT NULL DEFAULT '',
    reason         text NOT NULL DEFAULT '',
    data           jsonb NOT NULL DEFAULT '{}',
    prev_hash      bytea NOT NULL,
    hash           bytea NOT NULL UNIQUE
);
CREATE INDEX audit_log_guild_idx ON audit_log (guild_id, id DESC);

CREATE FUNCTION audit_log_immutable() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'audit_log is append-only';
END $$;
CREATE TRIGGER audit_log_no_update BEFORE UPDATE OR DELETE ON audit_log
    FOR EACH ROW EXECUTE FUNCTION audit_log_immutable();
CREATE TRIGGER audit_log_no_truncate BEFORE TRUNCATE ON audit_log
    FOR EACH STATEMENT EXECUTE FUNCTION audit_log_immutable();

-- Least privilege for the runtime role.
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'osted_app') THEN
        GRANT USAGE ON SCHEMA public TO osted_app;
        GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO osted_app;
        GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO osted_app;
        REVOKE UPDATE, DELETE, TRUNCATE ON audit_log FROM osted_app;
        REVOKE ALL ON schema_migrations FROM osted_app;
    END IF;
END $$;
