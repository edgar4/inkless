CREATE TABLE applications (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    brand_color TEXT NOT NULL,
    webhook_url TEXT NOT NULL,
    allowed_origins TEXT NOT NULL,
    created_at INTEGER NOT NULL
);
CREATE TABLE api_keys (
    hash BLOB PRIMARY KEY,
    application_id TEXT NOT NULL REFERENCES applications(id),
    created_at INTEGER NOT NULL,
    revoked_at INTEGER
);
CREATE TABLE webhook_secrets (
    application_id TEXT NOT NULL REFERENCES applications(id),
    secret TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    expires_at INTEGER,
    PRIMARY KEY (application_id, secret)
);
CREATE TABLE documents (
    id TEXT PRIMARY KEY,
    application_id TEXT NOT NULL REFERENCES applications(id),
    sha256 TEXT NOT NULL,
    size INTEGER NOT NULL,
    pages INTEGER NOT NULL,
    content BLOB NOT NULL,
    created_at INTEGER NOT NULL
);
CREATE TABLE signing_requests (
    id TEXT PRIMARY KEY,
    application_id TEXT NOT NULL REFERENCES applications(id),
    document_id TEXT NOT NULL REFERENCES documents(id),
    state TEXT NOT NULL,
    routing TEXT NOT NULL,
    assurance TEXT NOT NULL,
    consent_version TEXT NOT NULL,
    locale TEXT NOT NULL,
    expires_at INTEGER NOT NULL,
    external_ref TEXT NOT NULL,
    metadata BLOB NOT NULL,
    sequence INTEGER NOT NULL,
    last_hash TEXT NOT NULL,
    revoke_reason TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    issued_at INTEGER,
    ended_at INTEGER,
    version INTEGER NOT NULL
);
CREATE INDEX signing_requests_updated ON signing_requests (application_id, updated_at, id);
CREATE INDEX signing_requests_state ON signing_requests (state, expires_at);
CREATE TABLE signers (
    request_id TEXT NOT NULL REFERENCES signing_requests(id),
    ref TEXT NOT NULL,
    name TEXT NOT NULL,
    email TEXT NOT NULL,
    ord INTEGER NOT NULL,
    state TEXT NOT NULL,
    signed_at INTEGER,
    declined_at INTEGER,
    decline_reason TEXT NOT NULL,
    PRIMARY KEY (request_id, ref)
);
CREATE TABLE events (
    id TEXT PRIMARY KEY,
    request_id TEXT NOT NULL REFERENCES signing_requests(id),
    seq INTEGER NOT NULL,
    type TEXT NOT NULL,
    at INTEGER NOT NULL,
    raw BLOB NOT NULL,
    UNIQUE (request_id, seq)
);
CREATE TABLE webhook_deliveries (
    event_id TEXT PRIMARY KEY REFERENCES events(id),
    application_id TEXT NOT NULL REFERENCES applications(id),
    request_id TEXT NOT NULL,
    type TEXT NOT NULL,
    seq INTEGER NOT NULL,
    payload BLOB NOT NULL,
    attempts INTEGER NOT NULL,
    next_attempt_at INTEGER NOT NULL,
    created_at INTEGER NOT NULL,
    delivered_at INTEGER,
    failed_at INTEGER,
    last_error TEXT NOT NULL
);
CREATE INDEX webhook_deliveries_due ON webhook_deliveries (next_attempt_at);
CREATE INDEX webhook_deliveries_request ON webhook_deliveries (request_id, seq);
CREATE INDEX webhook_deliveries_failed ON webhook_deliveries (application_id, failed_at);
CREATE TABLE sessions (
    id TEXT PRIMARY KEY,
    token_hash BLOB NOT NULL UNIQUE,
    request_id TEXT NOT NULL REFERENCES signing_requests(id),
    signer_ref TEXT NOT NULL,
    assertion BLOB NOT NULL,
    return_url TEXT NOT NULL,
    nonce TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    link_expires_at INTEGER NOT NULL,
    opened_at INTEGER,
    browser_hash BLOB UNIQUE,
    ceremony_expires_at INTEGER,
    ip TEXT NOT NULL,
    user_agent TEXT NOT NULL,
    code_sends INTEGER NOT NULL,
    outcome TEXT NOT NULL,
    outcome_at INTEGER,
    version INTEGER NOT NULL
);
CREATE TABLE challenges (
    id TEXT PRIMARY KEY,
    session_id TEXT NOT NULL REFERENCES sessions(id),
    code_hash BLOB NOT NULL,
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    attempts INTEGER NOT NULL,
    passed_at INTEGER,
    used_at INTEGER,
    version INTEGER NOT NULL
);
CREATE INDEX challenges_session ON challenges (session_id, created_at);
CREATE TABLE idempotency_keys (
    application_id TEXT NOT NULL REFERENCES applications(id),
    idem_key TEXT NOT NULL,
    request_hash BLOB NOT NULL,
    status INTEGER NOT NULL,
    response BLOB,
    created_at INTEGER NOT NULL,
    PRIMARY KEY (application_id, idem_key)
);
CREATE INDEX idempotency_keys_created ON idempotency_keys (created_at);
CREATE TABLE artifacts (
    request_id TEXT PRIMARY KEY REFERENCES signing_requests(id),
    final_pdf BLOB NOT NULL,
    evidence BLOB NOT NULL,
    created_at INTEGER NOT NULL
);
