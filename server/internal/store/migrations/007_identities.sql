-- Identities and approved devices.
--
-- Each account has one identity key pair. The private half lives only on the
-- account's devices (and, encrypted with the recovery code, here). A device can
-- read and send messages only after the identity signs it: either the first
-- device, a device already signed, or someone holding the recovery code. The
-- server stores the signatures but cannot make them, so it cannot add a device.

CREATE TABLE identities (
    user_id        uuid PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    public_key     text NOT NULL,          -- base64, raw P-256 ECDSA point
    recovery_blob  text NOT NULL,          -- identity private key, encrypted with the recovery code
    recovery_salt  text NOT NULL,
    created_at     timestamptz NOT NULL DEFAULT now()
);

ALTER TABLE device_keys ADD COLUMN sign_key text;       -- base64, raw P-256 ECDSA point
ALTER TABLE device_keys ADD COLUMN cert text;           -- identity's signature over the device (base64)
ALTER TABLE device_keys ADD COLUMN cert_at bigint;      -- unix seconds, part of what is signed

-- Who made each epoch, as the readers need it to check the epoch is genuine.
ALTER TABLE channel_epochs ADD COLUMN creator text;     -- JSON: the creator device's public parts and cert

-- An approval waiting to be picked up by the new device.
CREATE TABLE device_approvals (
    session_id   uuid PRIMARY KEY REFERENCES sessions(id) ON DELETE CASCADE,
    wrapped      text NOT NULL,            -- identity private key, encrypted for the new device
    approver     text NOT NULL,            -- JSON: the approving device's public parts and cert
    created_at   timestamptz NOT NULL DEFAULT now()
);

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'osted_app') THEN
        GRANT SELECT, INSERT, UPDATE, DELETE ON identities, device_approvals TO osted_app;
    END IF;
END $$;
