ALTER TABLE signing_requests ADD COLUMN invite INTEGER NOT NULL DEFAULT 0;
ALTER TABLE signers ADD COLUMN invited_at INTEGER;
ALTER TABLE signers ADD COLUMN invite_due_at INTEGER;
CREATE INDEX signers_invite_due ON signers (invite_due_at);
