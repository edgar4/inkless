// Package client is the Go client for the Inkless API v1 and a helper for
// receiving its Standard Webhooks events. Types mirror api/openapi.yaml.
package client

import (
	"encoding/json"
	"time"
)

// Request states.
const (
	StateDraft           = "draft"
	StateIssued          = "issued"
	StatePartiallySigned = "partially_signed"
	StateCompleted       = "completed"
	StateDeclined        = "declined"
	StateExpired         = "expired"
	StateRevoked         = "revoked"
)

// Signer states.
const (
	SignerWaiting  = "waiting"
	SignerReady    = "ready"
	SignerViewed   = "viewed"
	SignerSigned   = "signed"
	SignerDeclined = "declined"
	SignerVoided   = "voided"
)

// Event types.
const (
	EventRequestIssued    = "request.issued"
	EventSignerReady      = "signer.ready"
	EventSignerViewed     = "signer.viewed"
	EventSignerSigned     = "signer.signed"
	EventSignerDeclined   = "signer.declined"
	EventRequestCompleted = "request.completed"
	EventRequestDeclined  = "request.declined"
	EventRequestExpired   = "request.expired"
	EventRequestRevoked   = "request.revoked"
)

type Document struct {
	ID     string `json:"id"`
	SHA256 string `json:"sha256"`
	Size   int64  `json:"size"`
	Pages  int    `json:"pages"`
}

type SignerInput struct {
	Ref   string `json:"ref"`
	Name  string `json:"name"`
	Email string `json:"email"`
	Order int    `json:"order"`
}

type CreateSigningRequest struct {
	DocumentID     string          `json:"document_id"`
	Signers        []SignerInput   `json:"signers"`
	Routing        string          `json:"routing"`
	Assurance      string          `json:"assurance,omitempty"`
	ConsentVersion string          `json:"consent_version,omitempty"`
	Locale         string          `json:"locale,omitempty"`
	ExpiresAt      time.Time       `json:"expires_at"`
	ExternalRef    string          `json:"external_ref,omitempty"`
	Metadata       json.RawMessage `json:"metadata,omitempty"`
}

type Signer struct {
	Ref           string     `json:"ref"`
	Name          string     `json:"name"`
	Email         string     `json:"email"`
	Order         int        `json:"order"`
	State         string     `json:"state"`
	SignedAt      *time.Time `json:"signed_at,omitempty"`
	DeclinedAt    *time.Time `json:"declined_at,omitempty"`
	DeclineReason string     `json:"decline_reason,omitempty"`
}

type SigningRequest struct {
	ID             string          `json:"id"`
	State          string          `json:"state"`
	Sequence       int64           `json:"sequence"`
	ExternalRef    string          `json:"external_ref"`
	Metadata       json.RawMessage `json:"metadata"`
	Routing        string          `json:"routing"`
	Assurance      string          `json:"assurance"`
	ConsentVersion string          `json:"consent_version"`
	Locale         string          `json:"locale"`
	ExpiresAt      time.Time       `json:"expires_at"`
	Document       Document        `json:"document"`
	Signers        []Signer        `json:"signers"`
	RevokeReason   string          `json:"revoke_reason,omitempty"`
	ArtifactsReady bool            `json:"artifacts_ready"`
	CreatedAt      time.Time       `json:"created_at"`
	UpdatedAt      time.Time       `json:"updated_at"`
	IssuedAt       *time.Time      `json:"issued_at,omitempty"`
	EndedAt        *time.Time      `json:"ended_at,omitempty"`
}

type SigningRequestList struct {
	Data       []SigningRequest `json:"data"`
	NextCursor string           `json:"next_cursor,omitempty"`
}

// Assertion is the application's statement about the authenticated signer.
type Assertion struct {
	Subject         string    `json:"subject"`
	Email           string    `json:"email"`
	Method          string    `json:"method"`
	AuthenticatedAt time.Time `json:"authenticated_at"`
	Assurance       string    `json:"assurance"`
}

type CreateSession struct {
	Assertion Assertion `json:"assertion"`
	ReturnURL string    `json:"return_url"`
}

type Session struct {
	URL       string    `json:"url"`
	ExpiresAt time.Time `json:"expires_at"`
}

type Revoke struct {
	Reason string `json:"reason"`
}

// Event is the webhook envelope.
type Event struct {
	ID          string         `json:"id"`
	Type        string         `json:"type"`
	CreatedAt   time.Time      `json:"created_at"`
	RequestID   string         `json:"request_id"`
	ExternalRef string         `json:"external_ref"`
	Sequence    int64          `json:"sequence"`
	Request     SigningRequest `json:"request"`
}

type WebhookDelivery struct {
	EventID   string     `json:"event_id"`
	Type      string     `json:"type"`
	RequestID string     `json:"request_id"`
	Attempts  int        `json:"attempts"`
	LastError string     `json:"last_error,omitempty"`
	CreatedAt time.Time  `json:"created_at"`
	FailedAt  *time.Time `json:"failed_at,omitempty"`
}

type WebhookDeliveryList struct {
	Data []WebhookDelivery `json:"data"`
}

// Error is the API error body's "error" member.
type Error struct {
	Status  int    `json:"-"`
	Code    string `json:"code"`
	Message string `json:"message"`
}

func (e *Error) Error() string { return e.Code + ": " + e.Message }
