package client

import (
	"encoding/base64"
	"errors"
	"net/http"
	"strconv"
	"testing"
	"time"
)

func TestWebhookSignatures(t *testing.T) {
	oldS, newS := "whsec_"+base64.StdEncoding.EncodeToString([]byte("synthetic-old-secret")), "whsec_"+base64.StdEncoding.EncodeToString([]byte("synthetic-new-secret"))
	body := []byte(`{"id":"evt_1","type":"request.issued","sequence":1}`)
	now := time.Unix(1_800_000_000, 0)
	headers := func(secrets []string, ts time.Time, body []byte) http.Header {
		sig, err := SignWebhook(secrets, "evt_1", ts, body)
		if err != nil {
			t.Fatal(err)
		}
		h := http.Header{}
		h.Set("webhook-id", "evt_1")
		h.Set("webhook-timestamp", strconv.FormatInt(ts.Unix(), 10))
		h.Set("webhook-signature", sig)
		return h
	}
	for name, tc := range map[string]struct {
		signed, verify []string
		ts             time.Time
		body           []byte
		ok             bool
	}{
		"valid":            {[]string{newS}, []string{newS}, now, body, true},
		"rotation":         {[]string{oldS, newS}, []string{oldS}, now, body, true},
		"wrong secret":     {[]string{oldS}, []string{newS}, now, body, false},
		"tampered":         {[]string{newS}, []string{newS}, now, append([]byte(" "), body...), false},
		"stale":            {[]string{newS}, []string{newS}, now.Add(-6 * time.Minute), body, false},
		"future":           {[]string{newS}, []string{newS}, now.Add(6 * time.Minute), body, false},
		"within tolerance": {[]string{newS}, []string{newS}, now.Add(-4 * time.Minute), body, true},
	} {
		t.Run(name, func(t *testing.T) {
			h := headers(tc.signed, tc.ts, body)
			ev, err := VerifyWebhook(tc.verify, h, tc.body, now)
			if tc.ok && (err != nil || ev.ID != "evt_1" || ev.Sequence != 1) {
				t.Fatalf("%v %+v", err, ev)
			}
			if !tc.ok && !errors.Is(err, ErrWebhookSignature) {
				t.Fatalf("want ErrWebhookSignature, got %v", err)
			}
		})
	}
}
