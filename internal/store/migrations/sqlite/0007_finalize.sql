-- Keep the exact stamping/sealing result across failures between SQL and blob storage.
-- Removed in the transaction that publishes the locked files.
CREATE TABLE finalize_pending (
    envelope_id TEXT PRIMARY KEY REFERENCES envelopes (id),
    signed_pdf BLOB NOT NULL,
    signed_sha256 TEXT NOT NULL CHECK (length(signed_sha256) = 64),
    seal_level TEXT NOT NULL CHECK (seal_level IN ('','B-B','B-T','B-LT','B-LTA')),
    prepared_at TIMESTAMP NOT NULL
);

CREATE TABLE finished_files (
    envelope_id TEXT NOT NULL REFERENCES envelopes (id),
    filename TEXT NOT NULL CHECK (filename IN ('signed.pdf', 'certificate.pdf')),
    blob_key TEXT NOT NULL UNIQUE REFERENCES blobs (key),
    sha256 TEXT NOT NULL CHECK (length(sha256) = 64),
    PRIMARY KEY (envelope_id, filename)
);

CREATE TRIGGER finished_files_no_update BEFORE UPDATE ON finished_files
BEGIN
    SELECT RAISE(ABORT, 'finished files are immutable');
END;
CREATE TRIGGER finished_files_no_delete BEFORE DELETE ON finished_files
BEGIN
    SELECT RAISE(ABORT, 'finished files are immutable');
END;
CREATE TRIGGER finished_files_no_replace BEFORE INSERT ON finished_files
WHEN EXISTS (SELECT 1 FROM finished_files WHERE blob_key = NEW.blob_key
             OR (envelope_id = NEW.envelope_id AND filename = NEW.filename))
BEGIN
    SELECT RAISE(ABORT, 'finished files are immutable');
END;

CREATE TABLE webhook_events (
    id TEXT PRIMARY KEY,
    org_id TEXT NOT NULL REFERENCES organizations (id),
    envelope_id TEXT NOT NULL REFERENCES envelopes (id),
    event_type TEXT NOT NULL,
    payload TEXT NOT NULL CHECK (json_valid(payload)),
    created_at TIMESTAMP NOT NULL
);
CREATE INDEX webhook_events_org ON webhook_events (org_id, created_at, id);

-- MarkSigned and sending a previously self-signed draft both advance envelopes.updated_at.
-- Share the signing flow's job ID so either producer can observe readiness first.
CREATE VIEW envelopes_ready_to_finalize AS
    SELECT e.id, e.updated_at FROM envelopes e
    WHERE e.status = 'sent' AND e.deleted_at IS NULL
      AND EXISTS (SELECT 1 FROM signers WHERE envelope_id = e.id AND status = 'signed' AND lower(role) <> 'cc')
      AND NOT EXISTS (SELECT 1 FROM signers WHERE envelope_id = e.id AND status <> 'signed' AND lower(role) <> 'cc');

CREATE TRIGGER envelopes_enqueue_finalize AFTER UPDATE OF updated_at ON envelopes
WHEN NEW.status = 'sent'
BEGIN
    INSERT INTO jobs (id, kind, payload, run_at, max_attempts, created_at)
    SELECT 'envelope.finalize:' || id, 'envelope.finalize', JSON_OBJECT('envelope_id', id), updated_at, 10, updated_at
    FROM envelopes_ready_to_finalize WHERE id = NEW.id
    ON CONFLICT (id) DO NOTHING;
END;

-- Pick up envelopes already waiting when this migration is applied.
INSERT INTO jobs (id, kind, payload, run_at, max_attempts, created_at)
    SELECT 'envelope.finalize:' || id, 'envelope.finalize', JSON_OBJECT('envelope_id', id), updated_at, 10, updated_at
    FROM envelopes_ready_to_finalize WHERE TRUE
    ON CONFLICT (id) DO NOTHING;
