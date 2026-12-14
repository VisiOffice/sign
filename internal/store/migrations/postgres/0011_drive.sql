-- Pin the destination before the first PUT so replay after a lost response is idempotent.
CREATE TABLE drive_exports (
    envelope_id TEXT NOT NULL REFERENCES envelopes(id),
    kind TEXT NOT NULL CHECK (kind IN ('signed','certificate')),
    status TEXT NOT NULL CHECK (status IN ('pending','done','skipped','failed')),
    drive_file_id TEXT,
    path TEXT NOT NULL,
    issuer TEXT NOT NULL,
    subject TEXT NOT NULL,
    attempts INTEGER NOT NULL CHECK (attempts >= 0),
    last_error TEXT NOT NULL DEFAULT '',
    next_attempt_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (envelope_id, kind),
    CHECK ((drive_file_id IS NOT NULL) = (status = 'done')),
    CHECK ((next_attempt_at IS NOT NULL) = (status = 'pending'))
);
CREATE INDEX drive_exports_due ON drive_exports(next_attempt_at) WHERE status = 'pending';

-- As in signing_schedule, one job owns the right to enqueue the next tick.
CREATE TABLE drive_schedule (
    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
    job_id TEXT REFERENCES jobs(id)
);
INSERT INTO drive_schedule(singleton) VALUES (1);
