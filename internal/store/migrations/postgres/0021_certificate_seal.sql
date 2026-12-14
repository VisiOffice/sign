-- Preserve both exact PDF signatures across a publication retry.
ALTER TABLE finalize_pending ADD COLUMN certificate_pdf BYTEA;
ALTER TABLE finalize_pending ADD COLUMN certificate_sha256 TEXT CHECK (length(certificate_sha256) = 64);
ALTER TABLE finalize_pending ADD COLUMN certificate_head TEXT CHECK (length(certificate_head) = 64);
