-- Mobile authenticator: push-approval devices and their login challenges.
-- mfa_devices: one row per paired app install. Only the SHA-256 hash of
-- the per-device secret is stored; the push token (when present) is what
-- FCM uses to deliver approval requests.
-- mfa_push_challenges: one row per password-step completion that needs a
-- second factor. Bound to the browser HttpSession that is waiting at /mfa
-- (session_id) so an approval can only satisfy that exact session. The
-- browser /mfa page polls for approval and submits the challenge id; the
-- MFA provider then authenticates with a one-time-token factor.
CREATE TABLE mfa_devices (
    id uuid PRIMARY KEY,
    user_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    device_name varchar(100),
    device_secret_hash varchar(64) NOT NULL UNIQUE,
    push_token varchar(512),
    platform varchar(20) NOT NULL DEFAULT 'android',
    created_at timestamptz NOT NULL DEFAULT now(),
    last_seen_at timestamptz,
    revoked_at timestamptz
);
CREATE INDEX idx_mfa_devices_user ON mfa_devices(user_id);

CREATE TABLE mfa_push_challenges (
    id uuid PRIMARY KEY,
    user_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    session_id varchar(128) NOT NULL,
    ip_address varchar(64),
    user_agent varchar(512),
    status varchar(20) NOT NULL DEFAULT 'pending',
    created_at timestamptz NOT NULL DEFAULT now(),
    expires_at timestamptz NOT NULL,
    decided_at timestamptz
);
CREATE INDEX idx_mfa_push_challenges_user ON mfa_push_challenges(user_id, status);
CREATE INDEX idx_mfa_push_challenges_session ON mfa_push_challenges(session_id);
