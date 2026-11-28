CREATE TABLE applications (
    id VARCHAR(64) PRIMARY KEY,
    name TEXT NOT NULL,
    brand_color VARCHAR(255) NOT NULL,
    webhook_url TEXT NOT NULL,
    allowed_origins TEXT NOT NULL,
    created_at BIGINT NOT NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
CREATE TABLE api_keys (
    hash VARBINARY(64) PRIMARY KEY,
    application_id VARCHAR(64) NOT NULL REFERENCES applications(id),
    created_at BIGINT NOT NULL,
    revoked_at BIGINT
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
CREATE TABLE webhook_secrets (
    application_id VARCHAR(64) NOT NULL REFERENCES applications(id),
    secret VARCHAR(255) NOT NULL,
    created_at BIGINT NOT NULL,
    expires_at BIGINT,
    PRIMARY KEY (application_id, secret)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
CREATE TABLE documents (
    id VARCHAR(64) PRIMARY KEY,
    application_id VARCHAR(64) NOT NULL REFERENCES applications(id),
    sha256 VARCHAR(255) NOT NULL,
    size BIGINT NOT NULL,
    pages INT NOT NULL,
    content LONGBLOB NOT NULL,
    created_at BIGINT NOT NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
CREATE TABLE signing_requests (
    id VARCHAR(64) PRIMARY KEY,
    application_id VARCHAR(64) NOT NULL REFERENCES applications(id),
    document_id VARCHAR(64) NOT NULL REFERENCES documents(id),
    state VARCHAR(255) NOT NULL,
    routing VARCHAR(255) NOT NULL,
    assurance VARCHAR(255) NOT NULL,
    consent_version VARCHAR(255) NOT NULL,
    locale VARCHAR(255) NOT NULL,
    expires_at BIGINT NOT NULL,
    external_ref TEXT NOT NULL,
    metadata LONGBLOB NOT NULL,
    sequence BIGINT NOT NULL,
    last_hash VARCHAR(255) NOT NULL,
    revoke_reason TEXT NOT NULL,
    created_at BIGINT NOT NULL,
    updated_at BIGINT NOT NULL,
    issued_at BIGINT,
    ended_at BIGINT,
    version BIGINT NOT NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
CREATE INDEX signing_requests_updated ON signing_requests (application_id, updated_at, id);
CREATE INDEX signing_requests_state ON signing_requests (state, expires_at);
CREATE TABLE signers (
    request_id VARCHAR(64) NOT NULL REFERENCES signing_requests(id),
    ref VARCHAR(255) NOT NULL,
    name TEXT NOT NULL,
    email TEXT NOT NULL,
    ord INT NOT NULL,
    state VARCHAR(255) NOT NULL,
    signed_at BIGINT,
    declined_at BIGINT,
    decline_reason TEXT NOT NULL,
    PRIMARY KEY (request_id, ref)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
CREATE TABLE events (
    id VARCHAR(64) PRIMARY KEY,
    request_id VARCHAR(64) NOT NULL REFERENCES signing_requests(id),
    seq BIGINT NOT NULL,
    type VARCHAR(255) NOT NULL,
    at BIGINT NOT NULL,
    raw LONGBLOB NOT NULL,
    UNIQUE (request_id, seq)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
CREATE TABLE webhook_deliveries (
    event_id VARCHAR(64) PRIMARY KEY REFERENCES events(id),
    application_id VARCHAR(64) NOT NULL REFERENCES applications(id),
    request_id VARCHAR(64) NOT NULL,
    type VARCHAR(255) NOT NULL,
    seq BIGINT NOT NULL,
    payload LONGBLOB NOT NULL,
    attempts INT NOT NULL,
    next_attempt_at BIGINT NOT NULL,
    created_at BIGINT NOT NULL,
    delivered_at BIGINT,
    failed_at BIGINT,
    last_error TEXT NOT NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
CREATE INDEX webhook_deliveries_due ON webhook_deliveries (next_attempt_at);
CREATE INDEX webhook_deliveries_request ON webhook_deliveries (request_id, seq);
CREATE INDEX webhook_deliveries_failed ON webhook_deliveries (application_id, failed_at);
CREATE TABLE sessions (
    id VARCHAR(64) PRIMARY KEY,
    token_hash VARBINARY(64) NOT NULL UNIQUE,
    request_id VARCHAR(64) NOT NULL REFERENCES signing_requests(id),
    signer_ref VARCHAR(255) NOT NULL,
    assertion LONGBLOB NOT NULL,
    return_url TEXT NOT NULL,
    nonce VARCHAR(255) NOT NULL,
    created_at BIGINT NOT NULL,
    link_expires_at BIGINT NOT NULL,
    opened_at BIGINT,
    browser_hash VARBINARY(64) UNIQUE,
    ceremony_expires_at BIGINT,
    ip VARCHAR(255) NOT NULL,
    user_agent TEXT NOT NULL,
    code_sends INT NOT NULL,
    outcome VARCHAR(255) NOT NULL,
    outcome_at BIGINT,
    version BIGINT NOT NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
CREATE TABLE challenges (
    id VARCHAR(64) PRIMARY KEY,
    session_id VARCHAR(64) NOT NULL REFERENCES sessions(id),
    code_hash VARBINARY(64) NOT NULL,
    created_at BIGINT NOT NULL,
    expires_at BIGINT NOT NULL,
    attempts INT NOT NULL,
    passed_at BIGINT,
    used_at BIGINT,
    version BIGINT NOT NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
CREATE INDEX challenges_session ON challenges (session_id, created_at);
CREATE TABLE idempotency_keys (
    application_id VARCHAR(64) NOT NULL REFERENCES applications(id),
    idem_key VARCHAR(255) NOT NULL,
    request_hash VARBINARY(64) NOT NULL,
    status INT NOT NULL,
    response LONGBLOB,
    created_at BIGINT NOT NULL,
    PRIMARY KEY (application_id, idem_key)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
CREATE INDEX idempotency_keys_created ON idempotency_keys (created_at);
CREATE TABLE artifacts (
    request_id VARCHAR(64) PRIMARY KEY REFERENCES signing_requests(id),
    final_pdf LONGBLOB NOT NULL,
    evidence LONGBLOB NOT NULL,
    created_at BIGINT NOT NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
