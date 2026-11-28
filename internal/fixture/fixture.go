// Package fixture builds synthetic, fully valid evidence packages for tests
// and demos, optionally with a single injected fault. All keys come from an
// ephemeral devpki.Set; no real data is used.
package fixture

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"time"

	"github.com/digitorus/pdf"
	"github.com/go-jose/go-jose/v4"

	"github.com/edgar4/inkless/evidence"
	"github.com/edgar4/inkless/internal/devpki"
	"github.com/edgar4/inkless/internal/pack"
	"github.com/edgar4/inkless/internal/seal"
	"github.com/edgar4/inkless/internal/tsa"
)

// EvidenceKID is the key ID of the evidence signing key in fixture key lists.
const EvidenceKID = "dev-evidence-1"

// Faults selects at most one defect to inject into a built package.
type Faults struct {
	// BreakChain alters one event's prev_hash after linking, then signs and
	// timestamps normally.
	BreakChain bool
	// WrongKey signs the evidence with a key that is not the listed one.
	WrongKey bool
	// BadTimestamp stores a token over different bytes than evidence.jws.
	BadTimestamp bool
	// MissingSignature drops the second signer's signer.signed event.
	MissingSignature bool
}

// Fixture is a built evidence package and what a verifier needs to check it.
type Fixture struct {
	// Zip is the evidence package; Original and Final are the PDF before and after sealing.
	Zip, Original, Final []byte
	// RootThumbprint is the key-list root a verifier pins.
	RootThumbprint string
	// SealRoots and TSARoots hold the trust anchors for the seal and timestamp chains.
	SealRoots, TSARoots *x509.CertPool
	// PKI is the key material the package was built with.
	PKI *devpki.Set
	// Now is the build time.
	Now time.Time
}

// Build creates a package for a sequential two-signer request.
func Build(ctx context.Context, pki *devpki.Set, f Faults) (*Fixture, error) {
	now := time.Now().UTC().Truncate(time.Second)
	srv := httptest.NewServer(devpki.TSAHandler(pki.TSA, time.Now))
	defer srv.Close()

	original := SyntheticPDF(
		"Synthetic agreement for testing only.",
		"Party A and Party B are fictional. No real data.",
		"Reference: FIXTURE-0001",
	)
	pages, err := pageCount(original)
	if err != nil {
		return nil, err
	}
	final, err := seal.Seal(ctx, original, seal.Options{
		Signer: pki.Seal.Key,
		Chain:  []*x509.Certificate{pki.Seal.Cert},
		TSAURL: srv.URL,
		At:     now,
	})
	if err != nil {
		return nil, err
	}

	keyList, err := pack.SignKeyList(pki.KeyListRoot, evidence.KeyList{
		IssuedAt: now.Add(-time.Hour),
		Keys: []evidence.Key{{
			KID:       EvidenceKID,
			Alg:       string(jose.ES256),
			PublicKey: jose.JSONWebKey{Key: pki.EvidenceKey.Public()},
			NotBefore: now.Add(-time.Hour),
			Status:    evidence.KeyActive,
		}},
	})
	if err != nil {
		return nil, err
	}

	ev := Evidence(now, original, final, pages)
	if f.MissingSignature {
		ev.Events = dropSigned(ev.Events, "signer-2")
	}
	if linkErr := pack.Link(ev.Events); linkErr != nil {
		return nil, linkErr
	}
	if f.BreakChain {
		ev.Events[2].PrevHash = ev.Events[0].Hash
	}
	evJSON, err := evidence.Canonical(ev)
	if err != nil {
		return nil, err
	}

	in := pack.Input{
		Original:    original,
		Final:       final,
		SealChain:   []*x509.Certificate{pki.Seal.Cert},
		KeyList:     keyList,
		Signer:      pki.EvidenceKey,
		KeyID:       EvidenceKID,
		Timestamper: &tsa.Client{URL: srv.URL},
	}
	if f.WrongKey {
		if in.Signer, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader); err != nil {
			return nil, fmt.Errorf("generate wrong key: %w", err)
		}
	}
	if f.BadTimestamp {
		in.Timestamper = wrongData{in.Timestamper}
	}
	zip, err := pack.Assemble(ctx, ev.Request.ID, evJSON, in)
	if err != nil {
		return nil, err
	}

	tp, err := evidence.Thumbprint(pki.KeyListRoot.Public())
	if err != nil {
		return nil, err
	}
	fx := &Fixture{
		Zip: zip, Original: original, Final: final, RootThumbprint: tp, PKI: pki, Now: now,
		SealRoots: x509.NewCertPool(), TSARoots: x509.NewCertPool(),
	}
	fx.SealRoots.AddCert(pki.SealRoot.Cert)
	fx.TSARoots.AddCert(pki.TSARoot.Cert)
	return fx, nil
}

// Evidence returns synthetic evidence for a completed sequential request with
// two signers. Event hashes are not yet linked.
func Evidence(now time.Time, original, final []byte, pages int) *evidence.Evidence {
	consent := evidence.Consent{Version: "consent-v1", Text: "I have reviewed the document and agree to sign it electronically. (Synthetic consent text.)"}
	signers := []evidence.Signer{
		{Ref: "signer-1", Name: "Signer One", Email: "signer1@example.com", Order: 1},
		{Ref: "signer-2", Name: "Signer Two", Email: "signer2@example.com", Order: 2},
	}
	at := func(minute int) time.Time { return now.Add(time.Duration(minute-30) * time.Minute) }
	ev := &evidence.Evidence{
		Format:      evidence.Format,
		CreatedAt:   now,
		Application: evidence.Application{Name: "Example App (synthetic)"},
		Request: evidence.Request{
			ID: "req_fixture0001", ExternalRef: "ext-0001", Routing: "sequential",
			Assurance: "email_verified_ses", ExpiresAt: now.AddDate(0, 0, 14),
		},
		Document: evidence.Document{
			SHA256: evidence.SHA256Hex(original), Size: int64(len(original)), Pages: pages,
			OriginalRevisionLength: int64(len(original)),
			FinalSHA256:            evidence.SHA256Hex(final), FinalSize: int64(len(final)),
		},
		Signers: signers,
		Consent: consent,
	}
	ev.Events = append(ev.Events, evidence.Event{Type: "request.issued", At: at(0)})
	for i, s := range signers {
		base := 1 + i*10
		ev.Events = append(ev.Events,
			evidence.Event{Type: "signer.ready", At: at(base), Signer: s.Ref},
			evidence.Event{Type: "signer.viewed", At: at(base + 2), Signer: s.Ref},
			evidence.Event{Type: evidence.EventSignerSigned, At: at(base + 5), Signer: s.Ref, Data: signedData(s, at(base+1), ev.Document.SHA256, consent.Version, i)},
		)
	}
	ev.Events = append(ev.Events, evidence.Event{Type: "request.completed", At: at(25)})
	return ev
}

func signedData(s evidence.Signer, authAt time.Time, d0, consentVersion string, i int) json.RawMessage {
	assertion, _ := json.Marshal(map[string]any{
		"subject": "app-user-" + s.Ref, "email": s.Email, "method": "password",
		"authenticated_at": authAt, "assurance": "app_login",
	})
	b, _ := json.Marshal(evidence.SignedData{
		DocumentSHA256: d0,
		Consent:        evidence.ConsentRecord{Version: consentVersion, Accepted: true},
		Challenge:      evidence.Challenge{Method: evidence.ChallengeEmail, Result: evidence.ChallengePassed, Attempts: 1},
		Assertion:      assertion,
		IP:             []string{"203.0.113.10", "198.51.100.20"}[i%2],
		UserAgent:      "SyntheticAgent/1.0",
	})
	return b
}

func dropSigned(events []evidence.Event, ref string) []evidence.Event {
	var out []evidence.Event
	for _, e := range events {
		if e.Type != evidence.EventSignerSigned || e.Signer != ref {
			out = append(out, e)
		}
	}
	return out
}

func pageCount(b []byte) (int, error) {
	r, err := pdf.NewReader(bytes.NewReader(b), int64(len(b)))
	if err != nil {
		return 0, fmt.Errorf("read pdf: %w", err)
	}
	return r.NumPage(), nil
}

type wrongData struct{ pack.Timestamper }

func (w wrongData) Timestamp(ctx context.Context, data []byte) ([]byte, error) {
	return w.Timestamper.Timestamp(ctx, append([]byte("not the jws "), data...))
}
