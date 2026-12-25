-- A database older than v0.5.0 fails here: start v0.5.0 on it once first.
SELECT invite_due_at FROM signers LIMIT 1;
ALTER TABLE signers ADD COLUMN opens INTEGER NOT NULL DEFAULT 0;
ALTER TABLE signers ADD COLUMN sends INTEGER NOT NULL DEFAULT 0;
ALTER TABLE signers ADD COLUMN fails INTEGER NOT NULL DEFAULT 0;
ALTER TABLE signers ADD COLUMN counted_at BIGINT;
DELETE FROM settings WHERE name LIKE 'signer-limits/%';
ALTER TABLE documents DROP COLUMN content;
ALTER TABLE artifacts DROP COLUMN final_pdf;
ALTER TABLE artifacts DROP COLUMN evidence;
