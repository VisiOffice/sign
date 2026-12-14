-- What internal/pdfrepair found and did when an uploaded PDF was damaged and rewritten once at
-- upload (JSON: issues, actions, the received file's SHA-256 and the repaired file's). NULL when
-- the file was stored exactly as received. The repaired file is the version's original.
ALTER TABLE document_versions ADD COLUMN repair_report TEXT;
