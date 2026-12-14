-- Mail outbox: queued, sent and failed outgoing emails.
-- Bodies are cleared 30 days after sending while metadata is kept.

CREATE TABLE mail_outbox (
    id             TEXT PRIMARY KEY,
    kind           TEXT NOT NULL DEFAULT '',
    from_addr      TEXT NOT NULL DEFAULT '',
    from_name      TEXT NOT NULL DEFAULT '',
    reply_to_addr  TEXT NOT NULL DEFAULT '',
    reply_to_name  TEXT NOT NULL DEFAULT '',
    to_addr        TEXT NOT NULL,
    to_name        TEXT NOT NULL DEFAULT '',
    subject        TEXT NOT NULL,
    body_text      TEXT NOT NULL,
    body_html      TEXT NOT NULL,
    attachments    JSONB NOT NULL DEFAULT '[]',
    fallback_links JSONB NOT NULL DEFAULT '[]',
    status         TEXT NOT NULL DEFAULT 'queued' CHECK (status IN ('queued', 'sent', 'failed')),
    attempts       INTEGER NOT NULL DEFAULT 0 CHECK (attempts >= 0),
    last_error     TEXT,
    created_at     TIMESTAMPTZ NOT NULL,
    sent_at        TIMESTAMPTZ,
    body_purged_at TIMESTAMPTZ
);

CREATE INDEX mail_outbox_status ON mail_outbox (status, created_at);
CREATE INDEX mail_outbox_to ON mail_outbox (lower(to_addr));
CREATE INDEX mail_outbox_purge ON mail_outbox (sent_at) WHERE status = 'sent' AND body_purged_at IS NULL;
