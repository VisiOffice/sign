ALTER TABLE template_fields ADD COLUMN mapping_key TEXT CHECK (mapping_key ~ '^[a-z0-9_]{1,64}$');
