-- Per-device TOTP secrets: one row per authenticator instead of a single
-- users.mfa_secret. Existing secrets (already AES-256-GCM ciphertext, or
-- legacy plaintext the cipher falls back on) move over as confirmed rows;
-- the single-secret column is then dropped. Unconfirmed rows are pending
-- enrollments only.
CREATE TABLE mfa_secrets (
    id uuid PRIMARY KEY,
    user_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    secret varchar(256) NOT NULL,
    label varchar(100),
    confirmed boolean NOT NULL DEFAULT false,
    created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX idx_mfa_secrets_user ON mfa_secrets(user_id);

INSERT INTO mfa_secrets (id, user_id, secret, label, confirmed, created_at)
SELECT gen_random_uuid(), id, mfa_secret, 'Authenticator', mfa_enabled,
       COALESCE(created_at, now())
FROM users
WHERE mfa_secret IS NOT NULL;

ALTER TABLE users DROP COLUMN mfa_secret;
