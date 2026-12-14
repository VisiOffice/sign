CREATE TABLE api_keys (
    id           TEXT PRIMARY KEY NOT NULL,
    org_id       TEXT NOT NULL REFERENCES organizations (id) ON DELETE CASCADE,
    name         TEXT NOT NULL,
    prefix       TEXT NOT NULL CHECK (length(prefix) = 12),
    last4        TEXT NOT NULL CHECK (length(last4) = 4),
    hash_kind    TEXT NOT NULL DEFAULT 'sha256',
    hash         TEXT NOT NULL CHECK (hash_kind <> 'sha256' OR length(hash) = 64),
    created_by   TEXT NOT NULL REFERENCES users (id),
    created_at   TIMESTAMPTZ NOT NULL,
    last_used_at TIMESTAMPTZ,
    revoked_at   TIMESTAMPTZ,
    expires_at   TIMESTAMPTZ,
    UNIQUE (hash_kind, hash)
);

CREATE INDEX api_keys_org_created ON api_keys (org_id, created_at DESC, id DESC);
