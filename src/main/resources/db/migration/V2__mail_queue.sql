-- Turn the dev log table into a transactional outbox: rows are queued by the
-- business transaction and dispatched asynchronously with retry/backoff.
ALTER TABLE mail_outbox
    ADD COLUMN status       varchar(16) NOT NULL DEFAULT 'PENDING',
    ADD COLUMN attempts     integer     NOT NULL DEFAULT 0,
    ADD COLUMN next_retry_at timestamptz,
    ADD COLUMN last_error   text;

-- Rows recorded before this migration already served their dev purpose;
-- marking them SENT stops the dispatcher from replaying old reset links.
UPDATE mail_outbox SET status = 'SENT' WHERE status = 'PENDING';

CREATE INDEX idx_mail_outbox_queue
    ON mail_outbox (status, next_retry_at);
