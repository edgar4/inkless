CREATE TABLE applications (
    id              text PRIMARY KEY,
    name            text NOT NULL,
    brand_color     text NOT NULL DEFAULT '',
    webhook_url     text NOT NULL DEFAULT '',
    allowed_origins text[] NOT NULL DEFAULT '{}',
    created_at      timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE api_keys (
    hash           bytea PRIMARY KEY,
    application_id text NOT NULL REFERENCES applications(id),
    created_at     timestamptz NOT NULL DEFAULT now(),
    revoked_at     timestamptz
);

CREATE TABLE webhook_secrets (
    id             bigserial PRIMARY KEY,
    application_id text NOT NULL REFERENCES applications(id),
    secret         text NOT NULL,
    created_at     timestamptz NOT NULL DEFAULT now(),
    expires_at     timestamptz
);

CREATE TABLE documents (
    id             text PRIMARY KEY,
    application_id text NOT NULL REFERENCES applications(id),
    sha256         text NOT NULL,
    size           bigint NOT NULL,
    pages          int NOT NULL,
    content        bytea NOT NULL,
    created_at     timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE signing_requests (
    id              text PRIMARY KEY,
    application_id  text NOT NULL REFERENCES applications(id),
    document_id     text NOT NULL REFERENCES documents(id),
    state           text NOT NULL,
    routing         text NOT NULL,
    assurance       text NOT NULL,
    consent_version text NOT NULL,
    locale          text NOT NULL,
    expires_at      timestamptz NOT NULL,
    external_ref    text NOT NULL DEFAULT '',
    metadata        jsonb NOT NULL DEFAULT '{}',
    sequence        bigint NOT NULL DEFAULT 0,
    last_hash       text NOT NULL DEFAULT '',
    revoke_reason   text NOT NULL DEFAULT '',
    created_at      timestamptz NOT NULL,
    updated_at      timestamptz NOT NULL,
    issued_at       timestamptz,
    ended_at        timestamptz
);
CREATE INDEX signing_requests_updated ON signing_requests (application_id, updated_at, id);
CREATE INDEX signing_requests_open ON signing_requests (expires_at) WHERE state IN ('issued', 'partially_signed');

CREATE TABLE signers (
    request_id     text NOT NULL REFERENCES signing_requests(id),
    ref            text NOT NULL,
    name           text NOT NULL,
    email          text NOT NULL,
    ord            int NOT NULL,
    state          text NOT NULL,
    signed_at      timestamptz,
    declined_at    timestamptz,
    decline_reason text NOT NULL DEFAULT '',
    PRIMARY KEY (request_id, ref)
);

CREATE TABLE events (
    id         text PRIMARY KEY,
    request_id text NOT NULL REFERENCES signing_requests(id),
    seq        bigint NOT NULL,
    type       text NOT NULL,
    at         timestamptz NOT NULL,
    raw        bytea NOT NULL,
    UNIQUE (request_id, seq)
);

CREATE TABLE webhook_deliveries (
    event_id        text PRIMARY KEY REFERENCES events(id),
    application_id  text NOT NULL REFERENCES applications(id),
    request_id      text NOT NULL,
    type            text NOT NULL,
    payload         bytea NOT NULL,
    attempts        int NOT NULL DEFAULT 0,
    next_attempt_at timestamptz NOT NULL,
    created_at      timestamptz NOT NULL,
    delivered_at    timestamptz,
    failed_at       timestamptz,
    last_error      text NOT NULL DEFAULT ''
);
CREATE INDEX webhook_deliveries_due ON webhook_deliveries (next_attempt_at) WHERE delivered_at IS NULL AND failed_at IS NULL;

CREATE TABLE sessions (
    id                  text PRIMARY KEY,
    token_hash          bytea NOT NULL UNIQUE,
    request_id          text NOT NULL REFERENCES signing_requests(id),
    signer_ref          text NOT NULL,
    assertion           bytea NOT NULL,
    return_url          text NOT NULL,
    nonce               text NOT NULL,
    created_at          timestamptz NOT NULL,
    link_expires_at     timestamptz NOT NULL,
    opened_at           timestamptz,
    browser_hash        bytea UNIQUE,
    ceremony_expires_at timestamptz,
    ip                  text NOT NULL DEFAULT '',
    user_agent          text NOT NULL DEFAULT '',
    code_sends          int NOT NULL DEFAULT 0,
    outcome             text NOT NULL DEFAULT '',
    outcome_at          timestamptz
);

CREATE TABLE challenges (
    id         text PRIMARY KEY,
    session_id text NOT NULL REFERENCES sessions(id),
    code_hash  bytea NOT NULL,
    created_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL,
    attempts   int NOT NULL DEFAULT 0,
    passed_at  timestamptz,
    used_at    timestamptz,
    superseded boolean NOT NULL DEFAULT false
);
CREATE INDEX challenges_session ON challenges (session_id, created_at);

CREATE TABLE idempotency_keys (
    application_id text NOT NULL REFERENCES applications(id),
    key            text NOT NULL,
    request_hash   bytea NOT NULL,
    status         int NOT NULL DEFAULT 0,
    response       bytea,
    created_at     timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (application_id, key)
);

CREATE TABLE artifacts (
    request_id text PRIMARY KEY REFERENCES signing_requests(id),
    final_pdf  bytea NOT NULL,
    evidence   bytea NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now()
);
