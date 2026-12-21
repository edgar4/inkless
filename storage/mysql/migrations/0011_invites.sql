ALTER TABLE signing_requests ADD COLUMN invite INT NOT NULL DEFAULT 0;
ALTER TABLE signers ADD COLUMN invited_at BIGINT NULL, ADD COLUMN invite_due_at BIGINT NULL, ADD INDEX signers_invite_due (invite_due_at);
