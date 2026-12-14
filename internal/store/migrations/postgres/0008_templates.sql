CREATE TABLE templates (
    id                  TEXT PRIMARY KEY,
    org_id              TEXT NOT NULL,
    name                TEXT NOT NULL,
    description         TEXT NOT NULL DEFAULT '',
    document_id         TEXT NOT NULL,
    document_version_id TEXT NOT NULL,
    signing_order       TEXT NOT NULL DEFAULT 'parallel' CHECK (signing_order IN ('parallel', 'sequential')),
    created_by          TEXT NOT NULL,
    created_at          TIMESTAMPTZ NOT NULL,
    updated_at          TIMESTAMPTZ NOT NULL,
    archived_at         TIMESTAMPTZ,
    FOREIGN KEY (org_id, document_id) REFERENCES documents (org_id, id),
    FOREIGN KEY (document_id, document_version_id) REFERENCES document_versions (document_id, id)
);
CREATE INDEX templates_org ON templates (org_id, id);

CREATE TABLE template_roles (
    id            TEXT PRIMARY KEY,
    template_id   TEXT NOT NULL REFERENCES templates (id) ON DELETE CASCADE,
    name          TEXT NOT NULL,
    order_index   INTEGER NOT NULL DEFAULT 1 CHECK (order_index >= 0),
    default_name  TEXT NOT NULL DEFAULT '',
    default_email TEXT NOT NULL DEFAULT '',
    UNIQUE (template_id, id)
);
CREATE UNIQUE INDEX template_roles_name ON template_roles (template_id, lower(name));
CREATE INDEX template_roles_order ON template_roles (template_id, order_index, id);

CREATE TABLE template_fields (
    id                 TEXT NOT NULL,
    template_id        TEXT NOT NULL REFERENCES templates (id) ON DELETE CASCADE,
    role_id            TEXT NOT NULL,
    type               TEXT NOT NULL CHECK (type IN ('signature','initials','date','text','checkbox','number','email','phone')),
    page               INTEGER NOT NULL CHECK (page >= 1),
    x                  DOUBLE PRECISION NOT NULL CHECK (x >= 0 AND x <= 1),
    y                  DOUBLE PRECISION NOT NULL CHECK (y >= 0 AND y <= 1),
    width              DOUBLE PRECISION NOT NULL CHECK (width > 0 AND x + width <= 1),
    height             DOUBLE PRECISION NOT NULL CHECK (height > 0 AND y + height <= 1),
    required           BOOLEAN NOT NULL,
    label              TEXT NOT NULL DEFAULT '',
    validation_pattern TEXT NOT NULL DEFAULT '',
    default_value      TEXT,
    PRIMARY KEY (template_id, id),
    FOREIGN KEY (template_id, role_id) REFERENCES template_roles (template_id, id) ON DELETE CASCADE
);
CREATE INDEX template_fields_role ON template_fields (template_id, role_id);
