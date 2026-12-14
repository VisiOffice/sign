-- One active generation per signer. Rotation deletes its sessions in the same transaction.
ALTER TABLE envelopes ADD COLUMN email_code_required BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE signers ADD COLUMN link_issued_at TIMESTAMPTZ;
ALTER TABLE signers ADD COLUMN notified_at TIMESTAMPTZ;
ALTER TABLE signers ADD COLUMN void_notice_at TIMESTAMPTZ;
ALTER TABLE signers ADD COLUMN signed_notice_at TIMESTAMPTZ;
ALTER TABLE signers ADD COLUMN reminder_count INTEGER NOT NULL DEFAULT 0;
ALTER TABLE signers ADD COLUMN consent_version TEXT;
ALTER TABLE signers ADD COLUMN consented_at TIMESTAMPTZ;

CREATE TABLE signer_links (
    signer_id TEXT PRIMARY KEY REFERENCES signers(id) ON DELETE CASCADE,
    generation TEXT NOT NULL UNIQUE,
    token_hash TEXT UNIQUE CHECK (length(token_hash)=64),
    expires_at TIMESTAMPTZ NOT NULL,
    access_failures INTEGER NOT NULL DEFAULT 0,
    email_failures INTEGER NOT NULL DEFAULT 0,
    email_sent_at TIMESTAMPTZ
);
CREATE TABLE signer_sessions (
    id TEXT PRIMARY KEY CHECK (length(id)=64),
    generation TEXT NOT NULL REFERENCES signer_links(generation) ON DELETE CASCADE,
    idle_until TIMESTAMPTZ NOT NULL,
    access_verified BOOLEAN NOT NULL DEFAULT FALSE,
    email_verified BOOLEAN NOT NULL DEFAULT FALSE,
    email_hash TEXT,
    email_expires TIMESTAMPTZ,
    consent_record TEXT NOT NULL UNIQUE,
    consented_at TIMESTAMPTZ
);
CREATE INDEX signer_sessions_generation ON signer_sessions(generation);
CREATE INDEX signer_sessions_idle ON signer_sessions(idle_until);

-- Exactly one tick owns the right to schedule its successor.
CREATE TABLE signing_schedule (
    singleton INTEGER PRIMARY KEY CHECK(singleton=1),
    job_id TEXT REFERENCES jobs(id)
);
INSERT INTO signing_schedule(singleton) VALUES(1);

CREATE FUNCTION signing_close() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.status IN ('completed','expired','declined','voided') AND OLD.status<>NEW.status THEN
        DELETE FROM signer_links WHERE signer_id IN (SELECT id FROM signers WHERE envelope_id=NEW.id);
    END IF;
    RETURN NEW;
END;
$$;
CREATE TRIGGER signing_close AFTER UPDATE OF status ON envelopes
FOR EACH ROW EXECUTE FUNCTION signing_close();

-- MarkSigned takes its own envelope lock. Recheck the exact accepted session
-- under that lock, including rotations after the HTTP authorization check.
CREATE FUNCTION signing_authorize() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.status='signed' AND OLD.status<>'signed' AND NEW.consent_text LIKE 'VisiSign electronic signature consent v1.%'
        AND NOT EXISTS (
            SELECT 1 FROM signer_sessions ss JOIN signer_links l ON l.generation=ss.generation
            JOIN envelopes e ON e.id=NEW.envelope_id
            WHERE l.signer_id=NEW.id AND ss.consent_record=NEW.consent_text
              AND e.status='sent' AND (e.expires_at IS NULL OR e.expires_at>NEW.signed_at)
              AND ss.consented_at IS NOT NULL AND l.expires_at>NEW.signed_at
              AND ss.idle_until>NEW.signed_at
              AND (NEW.access_code_hash IS NULL OR ss.access_verified)
              AND (NOT e.email_code_required OR ss.email_verified)
        ) THEN
        RAISE EXCEPTION 'signing authorization expired';
    END IF;
    RETURN NEW;
END;
$$;
CREATE TRIGGER signing_authorize BEFORE UPDATE OF status ON signers
FOR EACH ROW EXECUTE FUNCTION signing_authorize();

CREATE FUNCTION signing_finish() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.status='signed' AND OLD.status<>'signed' THEN
        -- Multiple browsers can consent. Retain the acceptance time of the
        -- browser whose signature actually committed before deleting its session.
        UPDATE signers SET consented_at=(
            SELECT ss.consented_at FROM signer_sessions ss WHERE ss.consent_record=NEW.consent_text
        ) WHERE id=NEW.id AND NEW.consent_text LIKE 'VisiSign electronic signature consent v1.%';
        DELETE FROM signer_links WHERE signer_id=NEW.id;
        INSERT INTO jobs(id,kind,payload,run_at,max_attempts,created_at)
            SELECT 'signing.signed:' || NEW.id, 'signing.signed',
                jsonb_build_object('envelope_id',NEW.envelope_id,'signer_id',NEW.id), NEW.signed_at,10,NEW.signed_at
            WHERE EXISTS (SELECT 1 FROM envelopes WHERE id=NEW.envelope_id AND status='sent');
        INSERT INTO jobs(id,kind,payload,run_at,max_attempts,created_at)
            SELECT 'envelope.finalize:' || NEW.envelope_id, 'envelope.finalize',
                jsonb_build_object('envelope_id',NEW.envelope_id),NEW.signed_at,10,NEW.signed_at
            WHERE EXISTS (SELECT 1 FROM envelopes WHERE id=NEW.envelope_id AND status='sent')
              AND NOT EXISTS (SELECT 1 FROM signers WHERE envelope_id=NEW.envelope_id
                              AND lower(role)<>'cc' AND status<>'signed')
            ON CONFLICT(id) DO NOTHING;
    END IF;
    RETURN NEW;
END;
$$;
CREATE TRIGGER signing_finish AFTER UPDATE OF status ON signers
FOR EACH ROW EXECUTE FUNCTION signing_finish();
