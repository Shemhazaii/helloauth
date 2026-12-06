-- Journal of just-consumed refresh tokens, backing the refresh-race tolerance
-- (RefreshRaceToleranceAuthorizationService): a rotated-out token re-presented
-- within the grace window is treated as a concurrent double-submit (race loser),
-- not a reuse attack. Rows expire with the window; cleanup is lazy.
CREATE TABLE IF NOT EXISTS refresh_reuse_journal (
    token_value      text        NOT NULL,
    authorization_id varchar(255) NOT NULL,
    consumed_at      timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT refresh_reuse_journal_pkey PRIMARY KEY (token_value)
);

CREATE INDEX IF NOT EXISTS idx_refresh_reuse_journal_consumed
    ON refresh_reuse_journal (consumed_at);
