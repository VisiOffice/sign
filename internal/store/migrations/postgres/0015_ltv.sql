ALTER TABLE finalize_pending ADD COLUMN tsa_expires_at TIMESTAMPTZ;

-- Seed historical completions once. The worker inspects their locked PDF to
-- distinguish renewable seals from earlier signatures in the uploaded document.
CREATE TABLE ltv_documents (
    envelope_id TEXT PRIMARY KEY REFERENCES envelopes(id),
    legacy BOOLEAN NOT NULL DEFAULT FALSE,
    sequence INTEGER NOT NULL DEFAULT 0 CHECK (sequence >= 0),
    expires_at TIMESTAMPTZ,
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
    timestamp_at TIMESTAMPTZ NOT NULL,
    tsa TEXT NOT NULL CHECK (length(tsa) = 64),
    expires_at TIMESTAMPTZ NOT NULL,
    next_renewal_due TIMESTAMPTZ NOT NULL,
    PRIMARY KEY(envelope_id, sequence)
);

-- Commit non-reproducible signed bytes before the first external blob write.
CREATE TABLE ltv_pending (
    envelope_id TEXT PRIMARY KEY REFERENCES ltv_documents(envelope_id),
    sequence INTEGER NOT NULL,
    pdf BYTEA NOT NULL,
    sha256 TEXT NOT NULL CHECK (length(sha256) = 64),
    timestamp_at TIMESTAMPTZ NOT NULL,
    tsa TEXT NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    imprint_bits INTEGER NOT NULL
);

CREATE TABLE ltv_schedule (
    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
    job_id TEXT REFERENCES jobs(id)
);
INSERT INTO ltv_schedule(singleton) VALUES (1);

CREATE TRIGGER ltv_versions_no_change BEFORE UPDATE OR DELETE ON ltv_versions
FOR EACH ROW EXECUTE FUNCTION finished_files_refuse_change();
CREATE TRIGGER ltv_versions_no_truncate BEFORE TRUNCATE ON ltv_versions
FOR EACH STATEMENT EXECUTE FUNCTION finished_files_refuse_change();
