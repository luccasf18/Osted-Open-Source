-- End-to-end encrypted messages (Signal-style: no history for newcomers).
--
-- Every logged-in device (session) has its own key pair; the server keeps only
-- the public half. Each text channel moves through "epochs": a random key made
-- by one member's app and handed to every device that can read the channel at
-- that moment, encrypted for each of them. Messages are encrypted with their
-- epoch's key. When the set of devices changes (someone joins, leaves, logs in
-- on a new PC or logs out), the next message starts a new epoch, so newcomers
-- cannot read what came before and those who left cannot read what comes next.
-- The server stores and relays only ciphertext.

CREATE TABLE device_keys (
    session_id  uuid PRIMARY KEY REFERENCES sessions(id) ON DELETE CASCADE,
    user_id     uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    public_key  text NOT NULL,          -- base64 of the raw P-256 point (65 bytes)
    created_at  timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX device_keys_user_idx ON device_keys (user_id);

CREATE TABLE channel_epochs (
    channel_id    uuid NOT NULL REFERENCES channels(id) ON DELETE CASCADE,
    epoch         integer NOT NULL CHECK (epoch > 0),
    creator_key   text NOT NULL,        -- public key of the device that made it
    members_hash  bytea NOT NULL,       -- which devices it was made for
    created_at    timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (channel_id, epoch)
);

CREATE TABLE epoch_keys (
    channel_id  uuid NOT NULL,
    epoch       integer NOT NULL,
    session_id  uuid NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
    wrapped     text NOT NULL,          -- the epoch key, encrypted for this device only
    PRIMARY KEY (channel_id, epoch, session_id),
    FOREIGN KEY (channel_id, epoch) REFERENCES channel_epochs (channel_id, epoch) ON DELETE CASCADE
);
CREATE INDEX epoch_keys_session_idx ON epoch_keys (session_id, channel_id);

ALTER TABLE messages ADD COLUMN epoch integer NOT NULL DEFAULT 0;

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'osted_app') THEN
        GRANT SELECT, INSERT, UPDATE, DELETE ON device_keys, channel_epochs, epoch_keys TO osted_app;
    END IF;
END $$;
