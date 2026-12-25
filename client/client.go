package client

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/textproto"
	"net/url"
	"strings"
	"time"
)

const maxResponseSize = 256 << 20

// DefaultTimeout is the request timeout of the HTTP client created by New.
const DefaultTimeout = 30 * time.Second

// Client calls the Inkless API. The zero value is not usable: set BaseURL and
// APIKey. A Client is safe for concurrent use as long as its fields are not
// modified after first use.
//
// Methods that create state take an idempotency key. Pass the same key when
// retrying a call so the retry returns the first result; an empty key makes
// the client generate a fresh one, which makes the call non-retryable. API
// failures are returned as *Error.
type Client struct {
	// BaseURL is the service root without a trailing slash, for example
	// "https://inkless.example.test".
	BaseURL string
	// APIKey is the application's secret API key, sent as a bearer token.
	APIKey string
	// HTTP is the client used for requests. If nil, http.DefaultClient is used.
	HTTP *http.Client
}

// New returns a Client for the service at baseURL that authenticates with
// apiKey and uses an HTTP client with DefaultTimeout.
func New(baseURL, apiKey string) *Client {
	return &Client{BaseURL: strings.TrimRight(baseURL, "/"), APIKey: apiKey, HTTP: &http.Client{Timeout: DefaultTimeout}}
}

// IdempotencyKey returns a random key. Pass the same key when retrying a
// POST so the retry returns the first result.
func IdempotencyKey() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func (c *Client) do(ctx context.Context, method, path, idemKey, contentType string, body []byte, hdr http.Header, out any) error {
	req, err := http.NewRequestWithContext(ctx, method, c.BaseURL+path, bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("build request: %w", err)
	}
	for k, v := range hdr {
		req.Header[k] = v
	}
	req.Header.Set("Authorization", "Bearer "+c.APIKey)
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	if method == http.MethodPost {
		if idemKey == "" {
			idemKey = IdempotencyKey()
		}
		req.Header.Set("Idempotency-Key", idemKey)
	}
	hc := c.HTTP
	if hc == nil {
		hc = http.DefaultClient
	}
	resp, err := hc.Do(req)
	if err != nil {
		return fmt.Errorf("%s %s: %w", method, path, err)
	}
	defer func() { _ = resp.Body.Close() }()
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseSize))
	if err != nil {
		return fmt.Errorf("read response: %w", err)
	}
	if resp.StatusCode >= 300 {
		var e struct {
			Error Error `json:"error"`
		}
		if json.Unmarshal(data, &e) != nil || e.Error.Code == "" {
			e.Error = Error{Code: "http_error", Message: http.StatusText(resp.StatusCode)}
		}
		e.Error.Status = resp.StatusCode
		return &e.Error
	}
	switch o := out.(type) {
	case nil:
		return nil
	case *[]byte:
		*o = data
		return nil
	default:
		if err := json.Unmarshal(data, out); err != nil {
			return fmt.Errorf("decode response: %w", err)
		}
		return nil
	}
}

func get[T any](ctx context.Context, c *Client, path string) (*T, error) {
	var out T
	if err := c.do(ctx, http.MethodGet, path, "", "", nil, nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func post[T any](ctx context.Context, c *Client, path, idemKey string, in any) (*T, error) {
	body, err := json.Marshal(in)
	if err != nil {
		return nil, fmt.Errorf("encode request: %w", err)
	}
	var out T
	if err := c.do(ctx, http.MethodPost, path, idemKey, "application/json", body, nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func requestPath(id string, parts ...string) string {
	return strings.Join(append([]string{"/v1/signing-requests", url.PathEscape(id)}, parts...), "/")
}

// UploadDocument stores a PDF. The client sends the SHA-256 of the request
// body and Inkless rejects the upload if the received bytes do not match it.
func (c *Client) UploadDocument(ctx context.Context, pdf []byte, idemKey string) (*Document, error) {
	return c.upload(ctx, "application/pdf", pdf, idemKey)
}

// UploadDocuments merges PDFs, in order, into one stored document. Each PDF
// must pass the same checks as UploadDocument, and so must the result.
func (c *Client) UploadDocuments(ctx context.Context, pdfs [][]byte, idemKey string) (*Document, error) {
	h := sha256.New()
	for _, p := range pdfs {
		h.Write(p)
	}
	var body bytes.Buffer
	mw := multipart.NewWriter(&body)
	// A retry must send identical bytes to match the idempotency record.
	if err := mw.SetBoundary(hex.EncodeToString(h.Sum(nil))); err != nil {
		return nil, fmt.Errorf("encode request: %w", err)
	}
	for _, p := range pdfs {
		w, err := mw.CreatePart(textproto.MIMEHeader{
			"Content-Disposition": {`form-data; name="pdf"; filename="document.pdf"`},
			"Content-Type":        {"application/pdf"},
		})
		if err != nil {
			return nil, fmt.Errorf("encode request: %w", err)
		}
		_, _ = w.Write(p)
	}
	if err := mw.Close(); err != nil {
		return nil, fmt.Errorf("encode request: %w", err)
	}
	return c.upload(ctx, mw.FormDataContentType(), body.Bytes(), idemKey)
}

func (c *Client) upload(ctx context.Context, contentType string, body []byte, idemKey string) (*Document, error) {
	sum := sha256.Sum256(body)
	var d Document
	if err := c.do(ctx, http.MethodPost, "/v1/documents", idemKey, contentType, body,
		http.Header{"X-Expected-Sha256": {hex.EncodeToString(sum[:])}}, &d); err != nil {
		return nil, err
	}
	return &d, nil
}

// CreateSigningRequest creates a signing request in the draft state for an
// uploaded document. Call Issue to send it to the signers.
func (c *Client) CreateSigningRequest(ctx context.Context, in CreateSigningRequest, idemKey string) (*SigningRequest, error) { //nolint:gocritic // hugeParam: value parameter is public API used by other packages
	if len(in.SignatureFields) > 0 && in.ConsentVersion == "" {
		// A server older than the signature_fields field would ignore it;
		// naming the consent version makes that server refuse the request.
		in.ConsentVersion = FieldConsent
		if in.Assurance == AssuranceAppSession {
			in.ConsentVersion = "v4"
		}
	}
	return post[SigningRequest](ctx, c, "/v1/signing-requests", idemKey, in)
}

// Issue moves a draft signing request to issued so signers can start.
func (c *Client) Issue(ctx context.Context, id, idemKey string) (*SigningRequest, error) {
	return post[SigningRequest](ctx, c, requestPath(id, "issue"), idemKey, struct{}{})
}

// Revoke ends an open signing request. reason is recorded with the request.
func (c *Client) Revoke(ctx context.Context, id, reason, idemKey string) (*SigningRequest, error) {
	return post[SigningRequest](ctx, c, requestPath(id, "revoke"), idemKey, Revoke{Reason: reason})
}

// CreateSession starts a signing ceremony for one signer, identified by the
// ref given at creation, and returns the URL to send the signer to.
func (c *Client) CreateSession(ctx context.Context, id, signerRef string, in CreateSession, idemKey string) (*Session, error) { //nolint:gocritic // hugeParam: value parameter is public API used by other packages
	return post[Session](ctx, c, requestPath(id, "signers", url.PathEscape(signerRef), "sessions"), idemKey, in)
}

// GetSigningRequest returns the current state of a signing request.
func (c *Client) GetSigningRequest(ctx context.Context, id string) (*SigningRequest, error) {
	return get[SigningRequest](ctx, c, requestPath(id))
}

// ListSigningRequests returns requests updated at or after since, oldest
// first. Pass the returned NextCursor to continue.
func (c *Client) ListSigningRequests(ctx context.Context, since time.Time, cursor string) (*SigningRequestList, error) {
	q := url.Values{}
	if !since.IsZero() {
		q.Set("updated_since", since.UTC().Format(time.RFC3339Nano))
	}
	if cursor != "" {
		q.Set("cursor", cursor)
	}
	return get[SigningRequestList](ctx, c, "/v1/signing-requests?"+q.Encode())
}

// Artifact downloads "final.pdf" or "evidence.zip" of a completed request.
func (c *Client) Artifact(ctx context.Context, id, name string) ([]byte, error) {
	var b []byte
	if err := c.do(ctx, http.MethodGet, requestPath(id, "artifacts", url.PathEscape(name)), "", "", nil, nil, &b); err != nil {
		return nil, err
	}
	return b, nil
}

// FailedWebhookDeliveries lists webhook deliveries that exhausted their
// retries, for reconciliation with GetSigningRequest.
func (c *Client) FailedWebhookDeliveries(ctx context.Context) (*WebhookDeliveryList, error) {
	return get[WebhookDeliveryList](ctx, c, "/v1/webhook-deliveries?state=failed")
}
