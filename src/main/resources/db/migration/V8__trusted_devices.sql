-- Server-side trusted devices: the remember-device cookie now carries a
-- random deviceId whose SHA-256 hash lives here. A cookie alone is no
-- longer proof of trust — the row must exist, be unrevoked, and be
-- unexpired. Revoking a row (or deleting all of a user's rows on MFA
-- disable) instantly invalidates the corresponding cookie.
CREATE TABLE trusted_devices (
    id uuid PRIMARY KEY,
    user_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    token_hash varchar(64) NOT NULL UNIQUE,
    user_agent varchar(512),
    ip_address varchar(64),
    created_at timestamptz NOT NULL DEFAULT now(),
    expires_at timestamptz NOT NULL,
    revoked_at timestamptz
);
CREATE INDEX idx_trusted_devices_user ON trusted_devices(user_id);
