-- Organisation branding (brand colour, logo) and member-change audit log.

ALTER TABLE organizations ADD COLUMN brand_color TEXT NOT NULL DEFAULT '';
ALTER TABLE organizations ADD COLUMN logo_data_url TEXT;

CREATE TABLE org_audit_events (
    id             TEXT PRIMARY KEY,
    org_id         TEXT NOT NULL REFERENCES organizations (id) ON DELETE CASCADE,
    actor_user_id  TEXT REFERENCES users (id) ON DELETE SET NULL,
    target_user_id TEXT REFERENCES users (id) ON DELETE SET NULL,
    event_type     TEXT NOT NULL,
    detail         TEXT NOT NULL DEFAULT '{}' CHECK (json_valid(detail)),
    created_at     TIMESTAMP NOT NULL
);
CREATE INDEX org_audit_events_org ON org_audit_events (org_id, created_at, id);
