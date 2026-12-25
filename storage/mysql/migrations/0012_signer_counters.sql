-- A database older than v0.5.0 fails here: start v0.5.0 on it once first.
SELECT invite_due_at FROM signers LIMIT 1;
DELETE FROM settings WHERE name LIKE 'signer-limits/%';
ALTER TABLE signers ADD COLUMN opens INT NOT NULL DEFAULT 0, ADD COLUMN sends INT NOT NULL DEFAULT 0, ADD COLUMN fails INT NOT NULL DEFAULT 0, ADD COLUMN counted_at BIGINT NULL;
