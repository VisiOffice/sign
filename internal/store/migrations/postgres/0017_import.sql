-- Preserve the source and owner alongside each old id to reject cross-tenant reuse.
CREATE TABLE legacy_ids (
    kind TEXT NOT NULL,
    legacy_id TEXT NOT NULL,
    new_id TEXT NOT NULL,
    source TEXT NOT NULL,
    parent TEXT NOT NULL,
    PRIMARY KEY (kind, legacy_id)
);
