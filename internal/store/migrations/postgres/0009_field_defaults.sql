-- A field's default value is a suggestion the signing page pre-fills. It is never a signed value:
-- only what the signer submits is stored in value and stamped.
ALTER TABLE fields ADD COLUMN default_value TEXT NOT NULL DEFAULT '';
