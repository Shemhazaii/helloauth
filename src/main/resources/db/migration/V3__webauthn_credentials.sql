-- Passkeys (WebAuthn credentials). One row per enrolled authenticator.
-- credential_id is the raw opaque id from the browser (16-255 bytes);
-- keyed as the PK because the authentication ceremony only ever looks
-- up by credential id (usernameless login).
CREATE TABLE webauthn_credentials (
    credential_id               BYTEA        NOT NULL PRIMARY KEY,
    user_id                     UUID         NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    public_key                  BYTEA        NOT NULL,
    signature_count             BIGINT       NOT NULL DEFAULT 0,
    uv_initialized              BOOLEAN      NOT NULL DEFAULT FALSE,
    backup_eligible             BOOLEAN      NOT NULL DEFAULT FALSE,
    backup_state                BOOLEAN      NOT NULL DEFAULT FALSE,
    authenticator_transports    VARCHAR(255) NOT NULL DEFAULT '',
    public_key_credential_type  VARCHAR(64)  NOT NULL DEFAULT 'public-key',
    attestation_object          BYTEA,
    attestation_client_data_json BYTEA,
    label                       VARCHAR(128),
    created                     TIMESTAMPTZ  NOT NULL DEFAULT now(),
    last_used                   TIMESTAMPTZ
);

CREATE INDEX idx_webauthn_credentials_user
    ON webauthn_credentials (user_id);
