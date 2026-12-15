-- Chat attachments. Files live on disk (OSTED_UPLOAD_DIR); this table says who
-- sent what, where, and is the only way to reach a file: no row, no download.
CREATE TABLE attachments (
    id          uuid PRIMARY KEY,
    channel_id  uuid NOT NULL REFERENCES channels(id) ON DELETE CASCADE,
    uploader_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    message_id  uuid REFERENCES messages(id) ON DELETE CASCADE,  -- NULL until sent
    kind        text NOT NULL CHECK (kind IN ('image', 'video', 'audio', 'file')),
    mime        text NOT NULL,
    filename    text NOT NULL,
    size        bigint NOT NULL CHECK (size > 0),
    width       integer,
    height      integer,
    created_at  timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX attachments_message_idx ON attachments (message_id) WHERE message_id IS NOT NULL;
CREATE INDEX attachments_unsent_idx ON attachments (created_at) WHERE message_id IS NULL;

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'osted_app') THEN
        GRANT SELECT, INSERT, UPDATE, DELETE ON attachments TO osted_app;
    END IF;
END $$;
