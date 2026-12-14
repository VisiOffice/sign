-- Built-in sign-in: first-run setup, passkeys, emailed sign-in links, invites, WebAuthn
-- challenges and the server's own auth keys. Every token column holds the hex SHA-256 of a
-- 256-bit random token; the token itself is never stored.

CREATE TABLE setup_tokens (
    id         TEXT PRIMARY KEY CHECK (length(id) = 64),
    created_at TIMESTAMP NOT NULL,
    expires_at TIMESTAMP NOT NULL,
    used_at    TIMESTAMP
);

-- One row per WebAuthn credential. id is the credential id, base64url without padding.
CREATE TABLE passkeys (
    id                 TEXT PRIMARY KEY,
    user_id            TEXT NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    name               TEXT NOT NULL DEFAULT '',
    public_key         BLOB NOT NULL,
    attestation_type   TEXT NOT NULL DEFAULT '',
    attestation_format TEXT NOT NULL DEFAULT '',
    transports         TEXT NOT NULL DEFAULT '',
    aaguid             TEXT NOT NULL DEFAULT '',
    attachment         TEXT NOT NULL DEFAULT '',
    sign_count         INTEGER NOT NULL DEFAULT 0 CHECK (sign_count >= 0),
    user_present       BOOLEAN NOT NULL DEFAULT 0,
    user_verified      BOOLEAN NOT NULL DEFAULT 0,
    backup_eligible    BOOLEAN NOT NULL DEFAULT 0,
    backup_state       BOOLEAN NOT NULL DEFAULT 0,
    attestation_object BLOB,
    client_data_json   BLOB,
    created_at         TIMESTAMP NOT NULL,
    last_used_at       TIMESTAMP
);
CREATE INDEX passkeys_user ON passkeys (user_id);

-- A WebAuthn ceremony in progress. id is the hex SHA-256 of the random value in the
-- short-lived challenge cookie. Rows are deleted when used (single use) or expired.
CREATE TABLE webauthn_challenges (
    id         TEXT PRIMARY KEY CHECK (length(id) = 64),
    kind       TEXT NOT NULL CHECK (kind IN ('register', 'login')),
    user_id    TEXT REFERENCES users (id) ON DELETE CASCADE,
    data       TEXT NOT NULL CHECK (json_valid(data)),
    created_at TIMESTAMP NOT NULL,
    expires_at TIMESTAMP NOT NULL
);
CREATE INDEX webauthn_challenges_expires ON webauthn_challenges (expires_at);

-- Single-use sign-in links (emailed, or printed by `visisign user`).
CREATE TABLE sign_in_links (
    id         TEXT PRIMARY KEY CHECK (length(id) = 64),
    user_id    TEXT NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    created_at TIMESTAMP NOT NULL,
    expires_at TIMESTAMP NOT NULL,
    used_at    TIMESTAMP
);
CREATE INDEX sign_in_links_user ON sign_in_links (user_id);
CREATE INDEX sign_in_links_expires ON sign_in_links (expires_at);

-- An invitation to join an organisation. token_hash is NULL for invites accepted only by
-- signing in with a provider (the first-run setup of an OIDC-only install).
CREATE TABLE invites (
    id          TEXT PRIMARY KEY,
    org_id      TEXT NOT NULL REFERENCES organizations (id) ON DELETE CASCADE,
    email       TEXT NOT NULL,
    name        TEXT NOT NULL DEFAULT '',
    role        TEXT NOT NULL CHECK (role IN ('owner', 'admin', 'member')),
    token_hash  TEXT UNIQUE CHECK (token_hash IS NULL OR length(token_hash) = 64),
    invited_by  TEXT REFERENCES users (id) ON DELETE SET NULL,
    created_at  TIMESTAMP NOT NULL,
    expires_at  TIMESTAMP NOT NULL,
    accepted_at TIMESTAMP,
    accepted_by TEXT REFERENCES users (id) ON DELETE SET NULL,
    revoked_at  TIMESTAMP
);
CREATE INDEX invites_org ON invites (org_id);
CREATE INDEX invites_email ON invites (lower(email));

-- Random keys the server generates for itself on first use (e.g. the OIDC state cookie key).
CREATE TABLE auth_keys (
    name       TEXT PRIMARY KEY,
    value      BLOB NOT NULL,
    created_at TIMESTAMP NOT NULL
);
