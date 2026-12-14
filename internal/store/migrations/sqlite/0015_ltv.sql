ALTER TABLE finalize_pending ADD COLUMN tsa_expires_at TIMESTAMP;

-- Seed historical completions once. The worker inspects their locked PDF to
-- distinguish renewable seals from earlier signatures in the uploaded document.
CREATE TABLE ltv_documents (
    envelope_id TEXT PRIMARY KEY REFERENCES envelopes(id),
    legacy BOOLEAN NOT NULL DEFAULT FALSE,
    sequence INTEGER NOT NULL DEFAULT 0 CHECK (sequence >= 0),
    expires_at TIMESTAMP,
    imprint_bits INTEGER,
    job_id TEXT REFERENCES jobs(id)
);
INSERT INTO ltv_documents(envelope_id, legacy)
    SELECT envelope_id, TRUE FROM finished_files WHERE filename = 'signed.pdf';
CREATE INDEX ltv_documents_expiry ON ltv_documents(expires_at);

CREATE TABLE ltv_versions (
    envelope_id TEXT NOT NULL REFERENCES envelopes(id),
    sequence INTEGER NOT NULL CHECK (sequence > 0),
    previous_blob_key TEXT NOT NULL REFERENCES blobs(key),
    blob_key TEXT NOT NULL UNIQUE REFERENCES blobs(key),
    sha256 TEXT NOT NULL CHECK (length(sha256) = 64),
    timestamp_at TIMESTAMP NOT NULL,
    tsa TEXT NOT NULL CHECK (length(tsa) = 64),
    expires_at TIMESTAMP NOT NULL,
    next_renewal_due TIMESTAMP NOT NULL,
    PRIMARY KEY(envelope_id, sequence)
);

-- Commit non-reproducible signed bytes before the first external blob write.
CREATE TABLE ltv_pending (
    envelope_id TEXT PRIMARY KEY REFERENCES ltv_documents(envelope_id),
    sequence INTEGER NOT NULL,
    pdf BLOB NOT NULL,
    sha256 TEXT NOT NULL CHECK (length(sha256) = 64),
    timestamp_at TIMESTAMP NOT NULL,
    tsa TEXT NOT NULL,
    expires_at TIMESTAMP NOT NULL,
    imprint_bits INTEGER NOT NULL
);

CREATE TABLE ltv_schedule (
    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
    job_id TEXT REFERENCES jobs(id)
);
INSERT INTO ltv_schedule(singleton) VALUES (1);

CREATE TRIGGER ltv_versions_no_update BEFORE UPDATE ON ltv_versions
BEGIN
    SELECT RAISE(ABORT, 'archive versions are immutable');
END;
CREATE TRIGGER ltv_versions_no_delete BEFORE DELETE ON ltv_versions
BEGIN
    SELECT RAISE(ABORT, 'archive versions are immutable');
END;
CREATE TRIGGER ltv_versions_no_replace BEFORE INSERT ON ltv_versions
WHEN EXISTS (SELECT 1 FROM ltv_versions WHERE blob_key = NEW.blob_key
             OR (envelope_id = NEW.envelope_id AND sequence = NEW.sequence))
BEGIN
    SELECT RAISE(ABORT, 'archive versions are immutable');
END;
