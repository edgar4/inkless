package client

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// WebhookTolerance is the accepted clock skew for webhook-timestamp.
const WebhookTolerance = 5 * time.Minute

// ErrWebhookSignature is wrapped by every VerifyWebhook failure caused by the
// request headers or signature, so callers can reject with errors.Is.
var ErrWebhookSignature = errors.New("inkless: invalid webhook signature")

// SignWebhook returns the webhook-signature header value: one "v1,<base64>"
// entry per secret ("whsec_<base64>"), separated by spaces.
func SignWebhook(secrets []string, id string, ts time.Time, body []byte) (string, error) {
	var sigs []string
	for _, s := range secrets {
		key, err := secretKey(s)
		if err != nil {
			return "", err
		}
		sigs = append(sigs, "v1,"+base64.StdEncoding.EncodeToString(mac(key, id, ts.Unix(), body)))
	}
	return strings.Join(sigs, " "), nil
}

// VerifyWebhook checks the Standard Webhooks headers against any of the
// secrets ("whsec_<base64>"; several during rotation) and returns the event.
// now is compared with webhook-timestamp using WebhookTolerance. Failures
// caused by the request wrap ErrWebhookSignature; a malformed secret is a
// different error. Receivers must still dedupe by Event.ID,
// ignore events whose Sequence is not above the last one seen for the
// request, and reconcile with GET /v1/signing-requests/{id} on gaps.
func VerifyWebhook(secrets []string, h http.Header, body []byte, now time.Time) (*Event, error) {
	id, tsRaw, sigHeader := h.Get("webhook-id"), h.Get("webhook-timestamp"), h.Get("webhook-signature")
	if id == "" || tsRaw == "" || sigHeader == "" {
		return nil, fmt.Errorf("%w: missing headers", ErrWebhookSignature)
	}
	ts, err := strconv.ParseInt(tsRaw, 10, 64)
	if err != nil {
		return nil, fmt.Errorf("%w: bad timestamp", ErrWebhookSignature)
	}
	if d := now.Sub(time.Unix(ts, 0)); d > WebhookTolerance || d < -WebhookTolerance {
		return nil, fmt.Errorf("%w: timestamp outside tolerance", ErrWebhookSignature)
	}
	ok := false
	for _, s := range secrets {
		key, err := secretKey(s)
		if err != nil {
			return nil, err
		}
		want := mac(key, id, ts, body)
		for _, part := range strings.Fields(sigHeader) {
			v, sig, found := strings.Cut(part, ",")
			got, err := base64.StdEncoding.DecodeString(sig)
			if found && v == "v1" && err == nil && hmac.Equal(got, want) {
				ok = true
			}
		}
	}
	if !ok {
		return nil, ErrWebhookSignature
	}
	var e Event
	if err := json.Unmarshal(body, &e); err != nil {
		return nil, fmt.Errorf("decode event: %w", err)
	}
	if e.ID != id {
		return nil, fmt.Errorf("%w: id mismatch", ErrWebhookSignature)
	}
	return &e, nil
}

func secretKey(s string) ([]byte, error) {
	key, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(s, "whsec_"))
	if err != nil || len(key) == 0 {
		return nil, errors.New("inkless: malformed webhook secret")
	}
	return key, nil
}

func mac(key []byte, id string, ts int64, body []byte) []byte {
	m := hmac.New(sha256.New, key)
	_, _ = fmt.Fprintf(m, "%s.%d.", id, ts)
	_, _ = m.Write(body)
	return m.Sum(nil)
}
