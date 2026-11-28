package client

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"time"
)

type Client struct {
	BaseURL string
	APIKey  string
	HTTP    *http.Client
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
		return err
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
		return err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 256<<20))
	if err != nil {
		return err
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
		return json.Unmarshal(data, out)
	}
}

func (c *Client) postJSON(ctx context.Context, path, idemKey string, in, out any) error {
	body, err := json.Marshal(in)
	if err != nil {
		return err
	}
	return c.do(ctx, http.MethodPost, path, idemKey, "application/json", body, nil, out)
}

// UploadDocument stores a PDF. Inkless rejects it unless its SHA-256 matches.
func (c *Client) UploadDocument(ctx context.Context, pdf []byte, idemKey string) (*Document, error) {
	sum := sha256.Sum256(pdf)
	var d Document
	err := c.do(ctx, http.MethodPost, "/v1/documents", idemKey, "application/pdf", pdf,
		http.Header{"X-Expected-Sha256": {hex.EncodeToString(sum[:])}}, &d)
	return &d, err
}

func (c *Client) CreateSigningRequest(ctx context.Context, in CreateSigningRequest, idemKey string) (*SigningRequest, error) {
	var r SigningRequest
	return &r, c.postJSON(ctx, "/v1/signing-requests", idemKey, in, &r)
}

func (c *Client) Issue(ctx context.Context, id, idemKey string) (*SigningRequest, error) {
	var r SigningRequest
	return &r, c.postJSON(ctx, "/v1/signing-requests/"+url.PathEscape(id)+"/issue", idemKey, struct{}{}, &r)
}

func (c *Client) Revoke(ctx context.Context, id, reason, idemKey string) (*SigningRequest, error) {
	var r SigningRequest
	return &r, c.postJSON(ctx, "/v1/signing-requests/"+url.PathEscape(id)+"/revoke", idemKey, Revoke{Reason: reason}, &r)
}

func (c *Client) CreateSession(ctx context.Context, id, signerRef string, in CreateSession, idemKey string) (*Session, error) {
	var s Session
	return &s, c.postJSON(ctx, "/v1/signing-requests/"+url.PathEscape(id)+"/signers/"+url.PathEscape(signerRef)+"/sessions", idemKey, in, &s)
}

func (c *Client) GetSigningRequest(ctx context.Context, id string) (*SigningRequest, error) {
	var r SigningRequest
	return &r, c.do(ctx, http.MethodGet, "/v1/signing-requests/"+url.PathEscape(id), "", "", nil, nil, &r)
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
	var l SigningRequestList
	return &l, c.do(ctx, http.MethodGet, "/v1/signing-requests?"+q.Encode(), "", "", nil, nil, &l)
}

// Artifact downloads "final.pdf" or "evidence.zip" of a completed request.
func (c *Client) Artifact(ctx context.Context, id, name string) ([]byte, error) {
	var b []byte
	return b, c.do(ctx, http.MethodGet, "/v1/signing-requests/"+url.PathEscape(id)+"/artifacts/"+name, "", "", nil, nil, &b)
}

func (c *Client) FailedWebhookDeliveries(ctx context.Context) (*WebhookDeliveryList, error) {
	var l WebhookDeliveryList
	return &l, c.do(ctx, http.MethodGet, "/v1/webhook-deliveries?state=failed", "", "", nil, nil, &l)
}
