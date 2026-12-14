ALTER TABLE template_fields ADD COLUMN mapping_key TEXT
    CHECK (mapping_key IS NULL OR (length(mapping_key) BETWEEN 1 AND 64 AND mapping_key NOT GLOB '*[^a-z0-9_]*'));
