CREATE TABLE applications (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    brand_color TEXT NOT NULL,
    theme TEXT,
    webhook_url TEXT NOT NULL,
    allowed_origins TEXT NOT NULL,
    created_at BIGINT NOT NULL
);
CREATE TABLE api_keys (
    hash BYTEA PRIMARY KEY,
    application_id TEXT NOT NULL REFERENCES applications(id),
    created_at BIGINT NOT NULL,
    revoked_at BIGINT
);
CREATE TABLE webhook_secrets (
    application_id TEXT NOT NULL REFERENCES applications(id),
    secret TEXT NOT NULL,
    created_at BIGINT NOT NULL,
    expires_at BIGINT,
    PRIMARY KEY (application_id, secret)
);
CREATE TABLE documents (
    id TEXT PRIMARY KEY,
    application_id TEXT NOT NULL REFERENCES applications(id),
    sha256 TEXT NOT NULL,
    size BIGINT NOT NULL,
    pages INTEGER NOT NULL,
    content BYTEA,
    created_at BIGINT NOT NULL
);
CREATE INDEX documents_sha256 ON documents (sha256);
CREATE TABLE signing_requests (
    id TEXT PRIMARY KEY,
    application_id TEXT NOT NULL REFERENCES applications(id),
    document_id TEXT NOT NULL REFERENCES documents(id),
    state TEXT NOT NULL,
    routing TEXT NOT NULL,
    assurance TEXT NOT NULL,
    consent_version TEXT NOT NULL,
    locale TEXT NOT NULL,
    invite INTEGER NOT NULL DEFAULT 0,
    expires_at BIGINT NOT NULL,
    external_ref TEXT NOT NULL,
    metadata BYTEA NOT NULL,
    sequence BIGINT NOT NULL,
    last_hash TEXT NOT NULL,
    revoke_reason TEXT NOT NULL,
    created_at BIGINT NOT NULL,
    updated_at BIGINT NOT NULL,
    issued_at BIGINT,
    ended_at BIGINT,
    sealed INTEGER NOT NULL DEFAULT 0,
    seal_lease BIGINT,
    version BIGINT NOT NULL
);
CREATE INDEX signing_requests_unsealed ON signing_requests (state, sealed);
CREATE INDEX signing_requests_updated ON signing_requests (application_id, updated_at, id);
CREATE INDEX signing_requests_state ON signing_requests (state, expires_at);
CREATE TABLE signers (
    request_id TEXT NOT NULL REFERENCES signing_requests(id),
    ref TEXT NOT NULL,
    name TEXT NOT NULL,
    email TEXT NOT NULL,
    ord INTEGER NOT NULL,
    state TEXT NOT NULL,
    signed_at BIGINT,
    declined_at BIGINT,
    decline_reason TEXT NOT NULL,
    invited_at BIGINT,
    invite_due_at BIGINT,
    PRIMARY KEY (request_id, ref)
);
CREATE INDEX signers_invite_due ON signers (invite_due_at);
CREATE TABLE events (
    id TEXT PRIMARY KEY,
    request_id TEXT NOT NULL REFERENCES signing_requests(id),
    seq BIGINT NOT NULL,
    type TEXT NOT NULL,
    at BIGINT NOT NULL,
    raw BYTEA NOT NULL,
    UNIQUE (request_id, seq)
);
CREATE TABLE webhook_deliveries (
    event_id TEXT PRIMARY KEY REFERENCES events(id),
    application_id TEXT NOT NULL REFERENCES applications(id),
    request_id TEXT NOT NULL,
    type TEXT NOT NULL,
    seq BIGINT NOT NULL,
    payload BYTEA NOT NULL,
    attempts INTEGER NOT NULL,
    next_attempt_at BIGINT NOT NULL,
    created_at BIGINT NOT NULL,
    delivered_at BIGINT,
    failed_at BIGINT,
    last_error TEXT NOT NULL
);
CREATE INDEX webhook_deliveries_due ON webhook_deliveries (next_attempt_at);
CREATE INDEX webhook_deliveries_pending ON webhook_deliveries (delivered_at, failed_at, next_attempt_at);
CREATE INDEX webhook_deliveries_request ON webhook_deliveries (request_id, seq);
CREATE INDEX webhook_deliveries_failed ON webhook_deliveries (application_id, failed_at);
CREATE TABLE sessions (
    id TEXT PRIMARY KEY,
    token_hash BYTEA NOT NULL UNIQUE,
    request_id TEXT NOT NULL REFERENCES signing_requests(id),
    signer_ref TEXT NOT NULL,
    assertion BYTEA NOT NULL,
    return_url TEXT NOT NULL,
    nonce TEXT NOT NULL,
    created_at BIGINT NOT NULL,
    link_expires_at BIGINT NOT NULL,
    opened_at BIGINT,
    browser_hash BYTEA UNIQUE,
    ceremony_expires_at BIGINT,
    ip TEXT NOT NULL,
    user_agent TEXT NOT NULL,
    code_sends INTEGER NOT NULL,
    outcome TEXT NOT NULL,
    outcome_at BIGINT,
    version BIGINT NOT NULL
);
CREATE TABLE challenges (
    id TEXT PRIMARY KEY,
    session_id TEXT NOT NULL REFERENCES sessions(id),
    code_hash BYTEA NOT NULL,
    created_at BIGINT NOT NULL,
    expires_at BIGINT NOT NULL,
    attempts INTEGER NOT NULL,
    passed_at BIGINT,
    used_at BIGINT,
    version BIGINT NOT NULL
);
CREATE INDEX challenges_session ON challenges (session_id, created_at);
CREATE TABLE idempotency_keys (
    application_id TEXT NOT NULL REFERENCES applications(id),
    idem_key TEXT NOT NULL,
    request_hash BYTEA NOT NULL,
    status INTEGER NOT NULL,
    response BYTEA,
    created_at BIGINT NOT NULL,
    PRIMARY KEY (application_id, idem_key)
);
CREATE INDEX idempotency_keys_created ON idempotency_keys (created_at);
CREATE TABLE artifacts (
    request_id TEXT PRIMARY KEY REFERENCES signing_requests(id),
    final_pdf BYTEA,
    evidence BYTEA,
    final_pdf_sha256 TEXT,
    evidence_sha256 TEXT,
    created_at BIGINT NOT NULL
);
CREATE INDEX artifacts_final_pdf_sha256 ON artifacts (final_pdf_sha256);
CREATE INDEX artifacts_evidence_sha256 ON artifacts (evidence_sha256);
CREATE TABLE settings (
    name TEXT PRIMARY KEY,
    value BYTEA NOT NULL
);
