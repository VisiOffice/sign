-- The public API (/v1, internal/publicapi) and its outgoing webhooks (internal/webhook).

-- A field's mapping_key names its value in a signature request's form_data. Written only by
-- internal/envelope.
ALTER TABLE fields ADD COLUMN mapping_key TEXT CHECK (mapping_key ~ '^[a-z0-9_]{1,64}$');

-- What a /v1 caller attached to a signature request: its metadata object and test mode. Written
-- once by internal/publicapi while the envelope is still a draft; nothing else reads it.
CREATE TABLE api_requests (
    envelope_id TEXT PRIMARY KEY REFERENCES envelopes (id),
    metadata    TEXT NOT NULL DEFAULT '{}' CHECK (jsonb_typeof(metadata::jsonb) = 'object'),
    test_mode   BOOLEAN NOT NULL DEFAULT FALSE
);

-- Webhook endpoints of an organisation. events is a JSON array of event types; empty means all.
CREATE TABLE webhook_endpoints (
    id                   BIGSERIAL PRIMARY KEY,
    org_id               TEXT NOT NULL REFERENCES organizations (id) ON DELETE CASCADE,
    url                  TEXT NOT NULL,
    events               TEXT NOT NULL CHECK (jsonb_typeof(events::jsonb) = 'array'),
    secret               TEXT NOT NULL,
    enabled              BOOLEAN NOT NULL DEFAULT TRUE,
    consecutive_failures INTEGER NOT NULL DEFAULT 0,
    first_failure_at     TIMESTAMPTZ,
    last_delivery_at     TIMESTAMPTZ,
    created_at           TIMESTAMPTZ NOT NULL
);
CREATE INDEX webhook_endpoints_org ON webhook_endpoints (org_id, id);

-- One event for one endpoint. delivery_key is sent as X-VisiSign-Delivery and kept across
-- retries; request_json is the signature request as it was when the event was dispatched.
CREATE TABLE webhook_deliveries (
    id           BIGSERIAL PRIMARY KEY,
    delivery_key TEXT NOT NULL UNIQUE,
    endpoint_id  BIGINT NOT NULL REFERENCES webhook_endpoints (id) ON DELETE CASCADE,
    event_id     TEXT NOT NULL,
    event_type   TEXT NOT NULL,
    occurred_at  TIMESTAMPTZ NOT NULL,
    request_json TEXT NOT NULL CHECK (request_json::jsonb IS NOT NULL),
    attempts     INTEGER NOT NULL DEFAULT 0,
    finished     BOOLEAN NOT NULL DEFAULT FALSE,
    UNIQUE (endpoint_id, event_id)
);
CREATE TABLE webhook_attempts (
    delivery_id BIGINT NOT NULL REFERENCES webhook_deliveries (id) ON DELETE CASCADE,
    attempt     INTEGER NOT NULL,
    started_at  TIMESTAMPTZ NOT NULL,
    http_status INTEGER,
    duration_ms BIGINT,
    PRIMARY KEY (delivery_id, attempt)
);

-- The recurring dispatcher job, as signing_schedule does for the signing tick.
CREATE TABLE webhook_schedule (
    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
    job_id    TEXT REFERENCES jobs (id)
);
INSERT INTO webhook_schedule (singleton) VALUES (1);

-- How far the dispatcher has read each envelope's audit trail. The trigger records the newest
-- sequence number in the appending transaction, so events committed by any process, in any
-- order, are found. It writes only this table.
CREATE TABLE webhook_cursors (
    envelope_id TEXT PRIMARY KEY REFERENCES envelopes (id),
    org_id      TEXT NOT NULL,
    seq         BIGINT NOT NULL DEFAULT 0,
    newest_seq  BIGINT NOT NULL
);
CREATE INDEX webhook_cursors_pending ON webhook_cursors (envelope_id) WHERE newest_seq > seq;
INSERT INTO webhook_cursors (envelope_id, org_id, seq, newest_seq)
    SELECT a.envelope_id, e.org_id, max(a.seq), max(a.seq) FROM audit_events a JOIN envelopes e ON e.id = a.envelope_id
    GROUP BY a.envelope_id, e.org_id;
CREATE FUNCTION webhook_cursor() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    INSERT INTO webhook_cursors (envelope_id, org_id, newest_seq)
        SELECT NEW.envelope_id, org_id, NEW.seq FROM envelopes WHERE id = NEW.envelope_id
    ON CONFLICT (envelope_id) DO UPDATE SET newest_seq = GREATEST(webhook_cursors.newest_seq, excluded.newest_seq);
    RETURN NEW;
END;
$$;
CREATE TRIGGER webhook_cursor AFTER INSERT ON audit_events FOR EACH ROW EXECUTE FUNCTION webhook_cursor();
