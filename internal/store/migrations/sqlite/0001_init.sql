-- Users, sign-in identities, sessions, organisations, file records and the job queue.
-- Times are TEXT in UTC written by the Go driver ("2006-01-02 15:04:05.999999999+00:00");
-- the TIMESTAMP declared type makes the driver read them back as time.Time.

CREATE TABLE users (
    id             TEXT PRIMARY KEY,
    display_name   TEXT NOT NULL DEFAULT '',
    email          TEXT,
    email_verified BOOLEAN NOT NULL DEFAULT 0,
    created_at     TIMESTAMP NOT NULL,
    disabled_at    TIMESTAMP
);
-- Not unique: users are identified by (issuer, subject), never by email alone.
CREATE INDEX users_email ON users (lower(email));

CREATE TABLE identities (
    user_id    TEXT NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    issuer     TEXT NOT NULL,
    subject    TEXT NOT NULL,
    created_at TIMESTAMP NOT NULL,
    UNIQUE (issuer, subject)
);
CREATE INDEX identities_user ON identities (user_id);

-- id is the hex SHA-256 of the session token; the token itself is never stored.
CREATE TABLE sessions (
    id           TEXT PRIMARY KEY CHECK (length(id) = 64),
    user_id      TEXT NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    created_at   TIMESTAMP NOT NULL,
    last_seen_at TIMESTAMP NOT NULL,
    expires_at   TIMESTAMP NOT NULL,
    ip           TEXT NOT NULL DEFAULT '',
    user_agent   TEXT NOT NULL DEFAULT ''
);
CREATE INDEX sessions_user ON sessions (user_id);
CREATE INDEX sessions_expires ON sessions (expires_at);

CREATE TABLE organizations (
    id         TEXT PRIMARY KEY,
    name       TEXT NOT NULL,
    slug       TEXT NOT NULL UNIQUE,
    created_at TIMESTAMP NOT NULL
);

CREATE TABLE memberships (
    org_id     TEXT NOT NULL REFERENCES organizations (id) ON DELETE CASCADE,
    user_id    TEXT NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    role       TEXT NOT NULL CHECK (role IN ('owner', 'admin', 'member')),
    created_at TIMESTAMP NOT NULL,
    UNIQUE (org_id, user_id)
);
CREATE INDEX memberships_user ON memberships (user_id);

-- Every stored file, with the SHA-256 checked on each read. A locked row is permanent.
CREATE TABLE blobs (
    id           TEXT PRIMARY KEY,
    backend      TEXT NOT NULL,
    key          TEXT NOT NULL UNIQUE,
    sha256       TEXT NOT NULL CHECK (length(sha256) = 64),
    size         INTEGER NOT NULL CHECK (size >= 0),
    content_type TEXT NOT NULL DEFAULT '',
    created_at   TIMESTAMP NOT NULL,
    locked_at    TIMESTAMP
);
CREATE TRIGGER blobs_locked_no_delete BEFORE DELETE ON blobs
WHEN OLD.locked_at IS NOT NULL
BEGIN
    SELECT RAISE(ABORT, 'blob is locked');
END;
CREATE TRIGGER blobs_locked_no_update BEFORE UPDATE ON blobs
WHEN OLD.locked_at IS NOT NULL
BEGIN
    SELECT RAISE(ABORT, 'blob is locked');
END;

CREATE TABLE jobs (
    id           TEXT PRIMARY KEY,
    kind         TEXT NOT NULL,
    payload      TEXT NOT NULL DEFAULT '{}' CHECK (json_valid(payload)),
    run_at       TIMESTAMP NOT NULL,
    attempts     INTEGER NOT NULL DEFAULT 0,
    max_attempts INTEGER NOT NULL CHECK (max_attempts >= 1),
    locked_until TIMESTAMP,
    last_error   TEXT,
    created_at   TIMESTAMP NOT NULL,
    done_at      TIMESTAMP,
    dead_at      TIMESTAMP
);
CREATE INDEX jobs_pending ON jobs (run_at) WHERE done_at IS NULL AND dead_at IS NULL;
