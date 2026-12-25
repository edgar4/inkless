CREATE TABLE applications (
    id varchar(64) NOT NULL,
    name text NOT NULL,
    brand_color varchar(255) NOT NULL,
    webhook_url text NOT NULL,
    allowed_origins text NOT NULL,
    created_at bigint NOT NULL,
    theme mediumtext,
    PRIMARY KEY (id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
CREATE TABLE api_keys (
    hash varbinary(64) NOT NULL,
    application_id varchar(64) NOT NULL,
    created_at bigint NOT NULL,
    revoked_at bigint DEFAULT NULL,
    PRIMARY KEY (hash),
    KEY fk_api_keys_application_id (application_id),
    CONSTRAINT fk_api_keys_application_id FOREIGN KEY (application_id) REFERENCES applications (id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
CREATE TABLE webhook_secrets (
    application_id varchar(64) NOT NULL,
    secret varchar(255) NOT NULL,
    created_at bigint NOT NULL,
    expires_at bigint DEFAULT NULL,
    PRIMARY KEY (application_id,secret),
    CONSTRAINT fk_webhook_secrets_application_id FOREIGN KEY (application_id) REFERENCES applications (id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
CREATE TABLE documents (
    id varchar(64) NOT NULL,
    application_id varchar(64) NOT NULL,
    sha256 varchar(255) NOT NULL,
    size bigint NOT NULL,
    pages int NOT NULL,
    content longblob,
    created_at bigint NOT NULL,
    PRIMARY KEY (id),
    KEY fk_documents_application_id (application_id),
    KEY documents_sha256 (sha256),
    CONSTRAINT fk_documents_application_id FOREIGN KEY (application_id) REFERENCES applications (id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
CREATE TABLE signing_requests (
    id varchar(64) NOT NULL,
    application_id varchar(64) NOT NULL,
    document_id varchar(64) NOT NULL,
    state varchar(255) NOT NULL,
    routing varchar(255) NOT NULL,
    assurance varchar(255) NOT NULL,
    consent_version varchar(255) NOT NULL,
    locale varchar(255) NOT NULL,
    expires_at bigint NOT NULL,
    external_ref text NOT NULL,
    metadata longblob NOT NULL,
    sequence bigint NOT NULL,
    last_hash varchar(255) NOT NULL,
    revoke_reason text NOT NULL,
    created_at bigint NOT NULL,
    updated_at bigint NOT NULL,
    issued_at bigint DEFAULT NULL,
    ended_at bigint DEFAULT NULL,
    version bigint NOT NULL,
    sealed int NOT NULL DEFAULT '0',
    seal_lease bigint DEFAULT NULL,
    invite int NOT NULL DEFAULT '0',
    PRIMARY KEY (id),
    KEY signing_requests_updated (application_id,updated_at,id),
    KEY signing_requests_state (state,expires_at),
    KEY fk_signing_requests_document_id (document_id),
    KEY signing_requests_unsealed (state,sealed),
    CONSTRAINT fk_signing_requests_application_id FOREIGN KEY (application_id) REFERENCES applications (id),
    CONSTRAINT fk_signing_requests_document_id FOREIGN KEY (document_id) REFERENCES documents (id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
CREATE TABLE signers (
    request_id varchar(64) NOT NULL,
    ref varchar(255) NOT NULL,
    name text NOT NULL,
    email text NOT NULL,
    ord int NOT NULL,
    state varchar(255) NOT NULL,
    signed_at bigint DEFAULT NULL,
    declined_at bigint DEFAULT NULL,
    decline_reason text NOT NULL,
    invited_at bigint DEFAULT NULL,
    invite_due_at bigint DEFAULT NULL,
    PRIMARY KEY (request_id,ref),
    KEY signers_invite_due (invite_due_at),
    CONSTRAINT fk_signers_request_id FOREIGN KEY (request_id) REFERENCES signing_requests (id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
CREATE TABLE events (
    id varchar(64) NOT NULL,
    request_id varchar(64) NOT NULL,
    seq bigint NOT NULL,
    type varchar(255) NOT NULL,
    at bigint NOT NULL,
    raw longblob NOT NULL,
    PRIMARY KEY (id),
    UNIQUE KEY request_id (request_id,seq),
    CONSTRAINT fk_events_request_id FOREIGN KEY (request_id) REFERENCES signing_requests (id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
CREATE TABLE webhook_deliveries (
    event_id varchar(64) NOT NULL,
    application_id varchar(64) NOT NULL,
    request_id varchar(64) NOT NULL,
    type varchar(255) NOT NULL,
    seq bigint NOT NULL,
    payload longblob NOT NULL,
    attempts int NOT NULL,
    next_attempt_at bigint NOT NULL,
    created_at bigint NOT NULL,
    delivered_at bigint DEFAULT NULL,
    failed_at bigint DEFAULT NULL,
    last_error text NOT NULL,
    PRIMARY KEY (event_id),
    KEY webhook_deliveries_due (next_attempt_at),
    KEY webhook_deliveries_request (request_id,seq),
    KEY webhook_deliveries_failed (application_id,failed_at),
    KEY webhook_deliveries_pending (delivered_at,failed_at,next_attempt_at),
    CONSTRAINT fk_webhook_deliveries_application_id FOREIGN KEY (application_id) REFERENCES applications (id),
    CONSTRAINT fk_webhook_deliveries_event_id FOREIGN KEY (event_id) REFERENCES events (id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
CREATE TABLE sessions (
    id varchar(64) NOT NULL,
    token_hash varbinary(64) NOT NULL,
    request_id varchar(64) NOT NULL,
    signer_ref varchar(255) NOT NULL,
    assertion longblob NOT NULL,
    return_url text NOT NULL,
    nonce varchar(255) NOT NULL,
    created_at bigint NOT NULL,
    link_expires_at bigint NOT NULL,
    opened_at bigint DEFAULT NULL,
    browser_hash varbinary(64) DEFAULT NULL,
    ceremony_expires_at bigint DEFAULT NULL,
    ip varchar(255) NOT NULL,
    user_agent text NOT NULL,
    code_sends int NOT NULL,
    outcome varchar(255) NOT NULL,
    outcome_at bigint DEFAULT NULL,
    version bigint NOT NULL,
    PRIMARY KEY (id),
    UNIQUE KEY token_hash (token_hash),
    UNIQUE KEY browser_hash (browser_hash),
    KEY fk_sessions_request_id (request_id),
    CONSTRAINT fk_sessions_request_id FOREIGN KEY (request_id) REFERENCES signing_requests (id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
CREATE TABLE challenges (
    id varchar(64) NOT NULL,
    session_id varchar(64) NOT NULL,
    code_hash varbinary(64) NOT NULL,
    created_at bigint NOT NULL,
    expires_at bigint NOT NULL,
    attempts int NOT NULL,
    passed_at bigint DEFAULT NULL,
    used_at bigint DEFAULT NULL,
    version bigint NOT NULL,
    PRIMARY KEY (id),
    KEY challenges_session (session_id,created_at),
    CONSTRAINT fk_challenges_session_id FOREIGN KEY (session_id) REFERENCES sessions (id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
CREATE TABLE idempotency_keys (
    application_id varchar(64) NOT NULL,
    idem_key varchar(255) NOT NULL,
    request_hash varbinary(64) NOT NULL,
    status int NOT NULL,
    response longblob,
    created_at bigint NOT NULL,
    PRIMARY KEY (application_id,idem_key),
    KEY idempotency_keys_created (created_at),
    CONSTRAINT fk_idempotency_keys_application_id FOREIGN KEY (application_id) REFERENCES applications (id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
CREATE TABLE artifacts (
    request_id varchar(64) NOT NULL,
    final_pdf longblob,
    evidence longblob,
    created_at bigint NOT NULL,
    final_pdf_sha256 varchar(64) DEFAULT NULL,
    evidence_sha256 varchar(64) DEFAULT NULL,
    PRIMARY KEY (request_id),
    KEY artifacts_final_pdf_sha256 (final_pdf_sha256),
    KEY artifacts_evidence_sha256 (evidence_sha256),
    CONSTRAINT fk_artifacts_request_id FOREIGN KEY (request_id) REFERENCES signing_requests (id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
CREATE TABLE settings (
    name varchar(255) NOT NULL,
    value longblob NOT NULL,
    PRIMARY KEY (name)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
