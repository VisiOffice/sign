-- The user an envelope is sent on behalf of: its creator, or the user who created the API
-- key that created it. Sender names, emails and the self-sign rule all read it from here.
CREATE VIEW envelope_senders AS
    SELECT e.id AS envelope_id, COALESCE(k.created_by, e.created_by) AS user_id
    FROM envelopes e LEFT JOIN api_keys k ON k.id = e.created_by AND k.org_id = e.org_id;

-- A signer's account-free download of the finished files, made at completion when the files
-- were too large to attach. The mail transport sets token_hash as it delivers the email, so
-- only the SHA-256 of the 256-bit token is stored; a retried delivery replaces it.
CREATE TABLE completion_downloads (
    id          TEXT PRIMARY KEY,
    envelope_id TEXT NOT NULL REFERENCES envelopes (id),
    email       TEXT NOT NULL,
    token_hash  TEXT UNIQUE CHECK (length(token_hash) = 64),
    expires_at  TIMESTAMPTZ NOT NULL
);
CREATE INDEX completion_downloads_envelope ON completion_downloads (envelope_id);
