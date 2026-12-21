package service

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/edgar4/inkless/client"
	"github.com/edgar4/inkless/evidence"
)

func TestSigningMessages(t *testing.T) {
	at := time.Date(2026, 12, 21, 12, 34, 56, 0, time.FixedZone("local", 3600))
	request := &client.SigningRequest{
		ID: "req_test", EndedAt: &at, ConsentVersion: "v4",
		Signers: []client.Signer{
			{Ref: "a", Order: 1, Name: "Ana", SignedAt: &at},
			{Ref: "b", Order: 2, Name: "João", SignedAt: &at},
		},
	}
	event := func(ref, method string, drawing [][][]int) evidence.Event {
		data, err := json.Marshal(evidence.SignedData{
			Assertion: json.RawMessage("{\"method\":\"sso\"}"),
			Challenge: evidence.Challenge{Method: method, Result: evidence.ChallengePassed},
			Drawing:   drawing,
		})
		if err != nil {
			t.Fatal(err)
		}
		return evidence.Event{Type: client.EventSignerSigned, Signer: ref, Data: data}
	}
	events := []evidence.Event{
		event("b", client.AssuranceAppSession, [][][]int{{{1, 1}, {5, 6}}}),
		event("a", evidence.ChallengeEmail, nil),
	}
	for _, tc := range []struct{ locale, title, email, login, expiry string }{
		{"en", "Signing summary", "one-time code", "verified login", "10 minutes"},
		{"pt-PT", "Resumo das assinaturas", "código", "sessão", "10 minutos"},
	} {
		request.Locale = tc.locale
		msg := codeMessage("ana@example.test", "App 123456", tc.locale, "012345")
		before, _, found := strings.Cut(msg.Text, "App 123456")
		if !found || !strings.Contains(before, "012345") || strings.Contains(msg.Subject, "012345") || !strings.Contains(msg.Text, tc.expiry) {
			t.Errorf("%s: unexpected code email: %+v", tc.locale, msg)
		}
		lines, drawings, marks := summary(request, "App", events)
		text := strings.Join(lines, "\n")
		for _, want := range []string{tc.title, tc.email, tc.login, "11:34:56 UTC", "sso", "v4", "req_test", "evidence.zip"} {
			if !strings.Contains(text, want) {
				t.Errorf("%s: missing %q in summary", tc.locale, want)
			}
		}
		if len(marks["b"]) != 1 || len(marks["a"]) != 0 {
			t.Fatal("wrong signature marks")
		}
		for i, drawing := range drawings {
			if strings.Contains(lines[i], "João") != (len(drawing) > 0) || (len(drawing) > 0 && !strings.Contains(lines[i], tc.login)) {
				t.Errorf("wrong signer details for %q", lines[i])
			}
		}
	}
}
