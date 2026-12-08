ALTER TABLE artifacts ADD INDEX artifacts_final_pdf_sha256 (final_pdf_sha256), ADD INDEX artifacts_evidence_sha256 (evidence_sha256);
