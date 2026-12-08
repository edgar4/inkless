ALTER TABLE signing_requests ADD COLUMN sealed INT NOT NULL DEFAULT 0, ADD COLUMN seal_lease BIGINT NULL, ADD INDEX signing_requests_unsealed (state, sealed);
