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

// Routing values for CreateSigningRequest.Routing.
const (
	// RoutingParallel lets all signers sign at once.
	RoutingParallel = "parallel"
	// RoutingSequential makes signers sign in SignerInput.Order.
	RoutingSequential = "sequential"
)

// AssuranceEmailCode is the signer authentication method that sends a code
// by email. It is the default.
const (
	AssuranceEmailCode  = "email_code"
	AssuranceAppSession = "app_session"
	AssuranceAppReview  = "app_review"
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

// Document is an uploaded PDF.
type Document struct {
	ID string `json:"id"`
	// SHA256 is the lowercase hexadecimal SHA-256 of the PDF.
	SHA256 string `json:"sha256"`
	// Size is the PDF size in bytes.
	Size  int64 `json:"size"`
	Pages int   `json:"pages"`
}

// SignerInput describes one signer in a CreateSigningRequest.
type SignerInput struct {
	// Ref is the application's opaque id for the signer, unique within the
	// request.
	Ref   string `json:"ref"`
	Name  string `json:"name"`
	Email string `json:"email"`
	// Order is the signing position for sequential routing. If zero, the
	// signer's position in the list (1-based) is used.
	Order int `json:"order"`
}

// CreateSigningRequest is the body of Client.CreateSigningRequest.
type CreateSigningRequest struct {
	// DocumentID is a document of this application, see Client.UploadDocument.
	DocumentID string        `json:"document_id"`
	Signers    []SignerInput `json:"signers"`
	// Routing is "parallel" or "sequential"; empty selects "parallel".
	Routing string `json:"routing,omitempty"`
	// Assurance is the signer authentication method; empty selects
	// "email_code".
	Assurance string `json:"assurance,omitempty"`
	// InviteByEmail makes Inkless email each signer a signing link when it
	// is their turn, so the application needs no CreateSession call. It
	// requires the "email_code" assurance.
	InviteByEmail bool `json:"invite_by_email,omitempty"`
	// ConsentVersion selects the consent text; empty lets Inkless pick the
	// one that fits Assurance and SignatureFields.
	ConsentVersion string `json:"consent_version,omitempty"`
	// SignatureFields places each signer's drawn signature on the document.
	// Every signer needs a field, and then has to draw to sign. Leave it nil
	// to place none; an empty list is rejected. Inkless
	// returns them in Metadata as "signature_fields".
	SignatureFields []SignatureField `json:"signature_fields,omitzero"`
	// Locale is the language of the signing pages and consent text, "en" or
	// "pt-PT"; empty selects "en".
	Locale string `json:"locale,omitempty"`
	// ExpiresAt must be in the future and within one year; zero selects 30
	// days from now.
	ExpiresAt time.Time `json:"expires_at,omitzero"`
	// ExternalRef is the application's own reference, returned as given.
	ExternalRef string `json:"external_ref,omitempty"`
	// Metadata is a JSON object of at most 8 KiB, returned as given.
	Metadata json.RawMessage `json:"metadata,omitempty"`
}

// Signer is a signer of a signing request.
type Signer struct {
	Ref   string `json:"ref"`
	Name  string `json:"name"`
	Email string `json:"email"`
	Order int    `json:"order"`
	// State is one of the Signer* constants.
	State         string     `json:"state"`
	SignedAt      *time.Time `json:"signed_at,omitempty"`
	DeclinedAt    *time.Time `json:"declined_at,omitempty"`
	DeclineReason string     `json:"decline_reason,omitempty"`
	// InvitedAt is when Inkless last emailed the signer a link.
	InvitedAt *time.Time `json:"invited_at,omitempty"`
}

// SigningRequest is a document sent to one or more signers.
type SigningRequest struct {
	ID string `json:"id"`
	// State is one of the State* constants.
	State string `json:"state"`
	// Sequence is the sequence number of the latest event; 0 for drafts.
	Sequence int64 `json:"sequence"`
	// ExternalRef is the application's reference; empty when not given.
	ExternalRef    string          `json:"external_ref"`
	Metadata       json.RawMessage `json:"metadata"`
	Routing        string          `json:"routing"`
	Assurance      string          `json:"assurance"`
	ConsentVersion string          `json:"consent_version"`
	Locale         string          `json:"locale"`
	InviteByEmail  bool            `json:"invite_by_email"`
	ExpiresAt      time.Time       `json:"expires_at"`
	Document       Document        `json:"document"`
	Signers        []Signer        `json:"signers"`
	RevokeReason   string          `json:"revoke_reason,omitempty"`
	// ArtifactsReady reports whether final.pdf and evidence.zip can be
	// downloaded with Client.Artifact.
	ArtifactsReady bool       `json:"artifacts_ready"`
	CreatedAt      time.Time  `json:"created_at"`
	UpdatedAt      time.Time  `json:"updated_at"`
	IssuedAt       *time.Time `json:"issued_at,omitempty"`
	EndedAt        *time.Time `json:"ended_at,omitempty"`
}

// SigningRequestList is one page of Client.ListSigningRequests.
type SigningRequestList struct {
	Data []SigningRequest `json:"data"`
	// NextCursor is set when more requests follow; pass it to the next call.
	NextCursor string `json:"next_cursor,omitempty"`
}

// Assertion is the application's statement about the authenticated signer.
// Inkless stores it as received in the evidence; it does not verify it.
type Assertion struct {
	// Subject is the application's identifier of the signer.
	Subject string `json:"subject"`
	Email   string `json:"email"`
	// Method names how the application authenticated the signer, for example
	// "password" or "sso".
	Method          string    `json:"method"`
	AuthenticatedAt time.Time `json:"authenticated_at"`
	Assurance       string    `json:"assurance"`
}

// CreateSession is the body of Client.CreateSession.
type CreateSession struct {
	Assertion Assertion `json:"assertion"`
	// ReturnURL is where the signer returns after the ceremony. It must match
	// one of the application's allowed origins.
	ReturnURL string `json:"return_url"`
}

// Session is a signing ceremony link for one signer.
type Session struct {
	// URL is a one-use signing link.
	URL string `json:"url"`
	// ExpiresAt is when the link stops working if unopened.
	ExpiresAt time.Time `json:"expires_at"`
}

// Revoke is the body of Client.Revoke.
type Revoke struct {
	Reason string `json:"reason"`
}

// Event is the webhook envelope.
type Event struct {
	// ID is unique per event and equals the webhook-id header.
	ID string `json:"id"`
	// Type is one of the Event* constants.
	Type      string    `json:"type"`
	CreatedAt time.Time `json:"created_at"`
	RequestID string    `json:"request_id"`
	// ExternalRef is the request's external reference; empty when not given.
	ExternalRef string `json:"external_ref"`
	// Sequence increases per request and equals Request.Sequence.
	Sequence int64 `json:"sequence"`
	// Request is the request as of this event.
	Request SigningRequest `json:"request"`
}

// WebhookDelivery is a webhook event that could not be delivered.
type WebhookDelivery struct {
	EventID   string `json:"event_id"`
	Type      string `json:"type"`
	RequestID string `json:"request_id"`
	// Attempts is the number of delivery attempts made.
	Attempts  int        `json:"attempts"`
	LastError string     `json:"last_error,omitempty"`
	CreatedAt time.Time  `json:"created_at"`
	FailedAt  *time.Time `json:"failed_at,omitempty"`
}

// WebhookDeliveryList is the result of Client.FailedWebhookDeliveries.
type WebhookDeliveryList struct {
	Data []WebhookDelivery `json:"data"`
}

// Error is the API error body's "error" member. Client methods return it as
// *Error for any response with status 300 or above; use errors.As to read
// Status and Code.
type Error struct {
	// Status is the HTTP status code; it is not part of the JSON body.
	Status int `json:"-"`
	// Code is a stable machine-readable code such as "invalid_state".
	Code    string `json:"code"`
	Message string `json:"message"`
	// Hint suggests a fix for common mistakes; empty when there is none.
	Hint string `json:"hint,omitempty"`
}

// Error implements the error interface.
func (e *Error) Error() string {
	if e.Hint != "" {
		return e.Code + ": " + e.Message + " (" + e.Hint + ")"
	}
	return e.Code + ": " + e.Message
}
