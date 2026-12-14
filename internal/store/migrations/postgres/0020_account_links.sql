-- Replace any bootstrap token previously printed to the server log.
DELETE FROM setup_tokens;

-- Keep an immutable delivery reference while rotating the bearer on each attempt.
ALTER TABLE sign_in_links ADD COLUMN token_hash TEXT CHECK (token_hash IS NULL OR length(token_hash) = 64);
UPDATE sign_in_links SET token_hash = id;
CREATE UNIQUE INDEX sign_in_links_hash ON sign_in_links(token_hash);

ALTER TABLE invites ADD COLUMN emailed BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE invites ADD COLUMN operator_issued BOOLEAN NOT NULL DEFAULT FALSE;
UPDATE invites SET operator_issued = TRUE WHERE invited_by IS NULL AND
    ((role = 'owner' AND token_hash IS NULL) OR id IN (SELECT new_id FROM legacy_ids WHERE kind = 'invite'));
