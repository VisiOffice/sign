CREATE TABLE documents (
    id TEXT PRIMARY KEY,
    org_id TEXT NOT NULL REFERENCES organizations (id),
    title TEXT NOT NULL,
    source_kind TEXT NOT NULL CHECK (source_kind IN ('pdf', 'markdown')),
    created_by TEXT NOT NULL,
    created_at TIMESTAMP NOT NULL,
    UNIQUE (org_id, id)
);

CREATE TABLE document_versions (
    id TEXT PRIMARY KEY,
    document_id TEXT NOT NULL REFERENCES documents (id),
    blob_key TEXT NOT NULL,
    sha256 TEXT NOT NULL CHECK (length(sha256) = 64),
    page_count INTEGER NOT NULL CHECK (page_count > 0),
    page_sizes TEXT NOT NULL CHECK (json_valid(page_sizes)),
    suggested_fields TEXT NOT NULL DEFAULT '[]' CHECK (json_valid(suggested_fields)),
    markdown_source TEXT,
    created_at TIMESTAMP NOT NULL,
    UNIQUE (document_id, id)
);

CREATE TABLE envelopes (
    id TEXT PRIMARY KEY,
    org_id TEXT NOT NULL,
    document_id TEXT NOT NULL,
    -- The draft is prepared against a specific version; sending seals that selection.
    document_version_id TEXT NOT NULL,
    created_by TEXT NOT NULL,
    title TEXT NOT NULL,
    message TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'draft' CHECK (status IN ('draft','sent','completed','declined','voided','expired')),
    signing_order TEXT NOT NULL DEFAULT 'parallel' CHECK (signing_order IN ('parallel','sequential')),
    reminder_interval_days INTEGER NOT NULL DEFAULT 0 CHECK (reminder_interval_days >= 0),
    reminder_max INTEGER NOT NULL DEFAULT 0 CHECK (reminder_max >= 0),
    created_at TIMESTAMP NOT NULL,
    updated_at TIMESTAMP NOT NULL,
    expires_at TIMESTAMP,
    sent_at TIMESTAMP,
    completed_at TIMESTAMP,
    voided_at TIMESTAMP,
    void_reason TEXT,
    -- Keep the row for its immutable audit trail when a draft is discarded.
    deleted_at TIMESTAMP,
    FOREIGN KEY (org_id, document_id) REFERENCES documents (org_id, id),
    FOREIGN KEY (document_id, document_version_id) REFERENCES document_versions (document_id, id)
);
CREATE INDEX envelopes_list ON envelopes (org_id, id) WHERE deleted_at IS NULL;

CREATE TABLE signers (
    id TEXT PRIMARY KEY,
    envelope_id TEXT NOT NULL REFERENCES envelopes (id),
    name TEXT NOT NULL,
    email TEXT NOT NULL,
    role TEXT NOT NULL DEFAULT '',
    order_index INTEGER NOT NULL,
    client_ref TEXT,
    user_id TEXT REFERENCES users (id),
    status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending','waiting','viewed','signed','declined')),
    signed_at TIMESTAMP,
    declined_at TIMESTAMP,
    decline_reason TEXT,
    access_code_hash TEXT,
    consent_text TEXT NOT NULL DEFAULT '',
    UNIQUE (envelope_id, id),
    UNIQUE (envelope_id, client_ref),
    UNIQUE (envelope_id, user_id)
);
CREATE INDEX signers_order ON signers (envelope_id, order_index, id);

CREATE TABLE fields (
    id TEXT NOT NULL,
    envelope_id TEXT NOT NULL REFERENCES envelopes (id),
    signer_id TEXT,
    role TEXT NOT NULL DEFAULT '',
    type TEXT NOT NULL CHECK (type IN ('signature','initials','date','text','checkbox','number','email','phone')),
    page INTEGER NOT NULL CHECK (page >= 1),
    x DOUBLE PRECISION NOT NULL CHECK (x >= 0 AND x <= 1),
    y DOUBLE PRECISION NOT NULL CHECK (y >= 0 AND y <= 1),
    width DOUBLE PRECISION NOT NULL CHECK (width > 0 AND x + width <= 1),
    height DOUBLE PRECISION NOT NULL CHECK (height > 0 AND y + height <= 1),
    required BOOLEAN NOT NULL,
    label TEXT NOT NULL DEFAULT '',
    validation_pattern TEXT NOT NULL DEFAULT '',
    value TEXT,
    signature_data_url TEXT,
    filled_at TIMESTAMP,
    PRIMARY KEY (envelope_id, id),
    FOREIGN KEY (envelope_id, signer_id) REFERENCES signers (envelope_id, id)
);
CREATE INDEX fields_signer ON fields (envelope_id, signer_id);

CREATE TABLE audit_events (
    id TEXT PRIMARY KEY,
    envelope_id TEXT NOT NULL REFERENCES envelopes (id),
    seq BIGINT NOT NULL CHECK (seq > 0),
    event_hash TEXT NOT NULL CHECK (length(event_hash) = 64),
    event TEXT NOT NULL CHECK (json_valid(event)),
    UNIQUE (envelope_id, seq)
);
CREATE TRIGGER audit_events_no_update BEFORE UPDATE ON audit_events
BEGIN
    SELECT RAISE(ABORT, 'audit events are immutable');
END;
CREATE TRIGGER audit_events_no_delete BEFORE DELETE ON audit_events
BEGIN
    SELECT RAISE(ABORT, 'audit events are immutable');
END;
-- REPLACE can otherwise discard a conflicting row without invoking DELETE triggers.
CREATE TRIGGER audit_events_no_replace BEFORE INSERT ON audit_events
WHEN EXISTS (SELECT 1 FROM audit_events WHERE id = NEW.id OR (envelope_id = NEW.envelope_id AND seq = NEW.seq))
BEGIN
    SELECT RAISE(ABORT, 'audit events are immutable');
END;
