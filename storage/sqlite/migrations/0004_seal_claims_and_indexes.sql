ALTER TABLE signing_requests ADD COLUMN sealed INTEGER NOT NULL DEFAULT 0;
ALTER TABLE signing_requests ADD COLUMN seal_lease INTEGER;
UPDATE signing_requests SET sealed = 1 WHERE EXISTS (SELECT 1 FROM artifacts a WHERE a.request_id = signing_requests.id);
CREATE INDEX signing_requests_unsealed ON signing_requests (state, sealed);
CREATE INDEX webhook_deliveries_pending ON webhook_deliveries (delivered_at, failed_at, next_attempt_at);
CREATE INDEX documents_sha256 ON documents (sha256);
CREATE INDEX artifacts_final_pdf_sha256 ON artifacts (final_pdf_sha256);
CREATE INDEX artifacts_evidence_sha256 ON artifacts (evidence_sha256);
