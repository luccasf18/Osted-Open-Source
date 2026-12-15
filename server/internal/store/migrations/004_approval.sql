-- New accounts wait for the owner's approval before they can sign in.
ALTER TABLE users ADD COLUMN approved_at timestamptz;
CREATE INDEX users_pending_idx ON users (created_at) WHERE approved_at IS NULL;
