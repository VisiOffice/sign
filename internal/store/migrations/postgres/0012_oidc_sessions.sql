-- Only sessions created by an OIDC callback have provider identifiers.
ALTER TABLE sessions ADD COLUMN oidc_issuer TEXT;
ALTER TABLE sessions ADD COLUMN oidc_subject TEXT;
ALTER TABLE sessions ADD COLUMN oidc_sid TEXT;
CREATE INDEX sessions_oidc_subject ON sessions (oidc_issuer, oidc_subject) WHERE oidc_subject IS NOT NULL;
CREATE INDEX sessions_oidc_sid ON sessions (oidc_issuer, oidc_sid) WHERE oidc_sid IS NOT NULL;

CREATE TABLE oidc_logout_tokens (
    issuer     TEXT NOT NULL,
    jti_hash   TEXT NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (issuer, jti_hash)
);
CREATE INDEX oidc_logout_tokens_expires ON oidc_logout_tokens (expires_at);
