// Package evidence defines the Inkless evidence package v1 (evidence.zip):
// its types, canonicalisation, event hash chain, key list and builder.
// See docs/evidence-format.md.
package evidence

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"time"

	"github.com/gowebpki/jcs"
)

const (
	Format = "inkless-evidence/1"

	FileManifest      = "manifest.json"
	FileOriginal      = "original.pdf"
	FileFinal         = "final.pdf"
	FileEvidence      = "evidence.json"
	FileJWS           = "evidence.jws"
	FileTimestamp     = "evidence.tsr"
	FileKeyList       = "keys/keys.json"
	FileSealChain     = "keys/seal-chain.pem"
	GenesisPrevHash   = "0000000000000000000000000000000000000000000000000000000000000000"
	ChallengeEmail    = "email_code"
	ChallengePassed   = "passed"
	EventSignerSigned = "signer.signed"
)

// RequiredFiles lists every file of a v1 package other than the manifest.
var RequiredFiles = []string{FileOriginal, FileFinal, FileEvidence, FileJWS, FileTimestamp, FileKeyList, FileSealChain}

type Evidence struct {
	Format      string      `json:"format"`
	CreatedAt   time.Time   `json:"created_at"`
	Application Application `json:"application"`
	Request     Request     `json:"request"`
	Document    Document    `json:"document"`
	Signers     []Signer    `json:"signers"`
	Consent     Consent     `json:"consent"`
	Events      []Event     `json:"events"`
}

type Application struct {
	Name string `json:"name"`
}

type Request struct {
	ID          string    `json:"id"`
	ExternalRef string    `json:"external_ref"`
	Routing     string    `json:"routing"`
	Assurance   string    `json:"assurance"`
	ExpiresAt   time.Time `json:"expires_at"`
}

type Document struct {
	SHA256 string `json:"sha256"`
	Size   int64  `json:"size"`
	Pages  int    `json:"pages"`
	// OriginalRevisionLength is the number of leading bytes of final.pdf that
	// equal original.pdf.
	OriginalRevisionLength int64  `json:"original_revision_length"`
	FinalSHA256            string `json:"final_sha256"`
	FinalSize              int64  `json:"final_size"`
}

type Signer struct {
	Ref   string `json:"ref"`
	Name  string `json:"name"`
	Email string `json:"email"`
	Order int    `json:"order"`
}

type Consent struct {
	Version string `json:"version"`
	Text    string `json:"text"`
}

type Event struct {
	Seq      int64           `json:"seq"`
	Type     string          `json:"type"`
	At       time.Time       `json:"at"`
	Signer   string          `json:"signer,omitempty"`
	Data     json.RawMessage `json:"data,omitempty"`
	PrevHash string          `json:"prev_hash"`
	Hash     string          `json:"hash,omitempty"`
}

// SignedData is the data of a signer.signed event.
type SignedData struct {
	DocumentSHA256 string          `json:"document_sha256"`
	Consent        ConsentRecord   `json:"consent"`
	Challenge      Challenge       `json:"challenge"`
	Assertion      json.RawMessage `json:"assertion"`
	IP             string          `json:"ip"`
	UserAgent      string          `json:"user_agent"`
}

type ConsentRecord struct {
	Version  string `json:"version"`
	Accepted bool   `json:"accepted"`
}

type Challenge struct {
	Method   string `json:"method"`
	Result   string `json:"result"`
	Attempts int    `json:"attempts"`
}

// Canonical returns the RFC 8785 (JCS) form of v's JSON encoding.
func Canonical(v any) ([]byte, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	return jcs.Transform(b)
}

// SHA256Hex returns the lowercase hex SHA-256 of b.
func SHA256Hex(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

// EventHash returns the hash of one event given as a JSON object: SHA-256 of
// the JCS form of the object without its "hash" member.
func EventHash(rawEvent []byte) (string, error) {
	var m map[string]json.RawMessage
	if err := json.Unmarshal(rawEvent, &m); err != nil {
		return "", err
	}
	delete(m, "hash")
	c, err := Canonical(m)
	if err != nil {
		return "", err
	}
	return SHA256Hex(c), nil
}

// Link sets Seq, PrevHash and Hash on events in order.
func Link(events []Event) error {
	prev := GenesisPrevHash
	for i := range events {
		events[i].Seq = int64(i + 1)
		events[i].PrevHash = prev
		events[i].Hash = ""
		raw, err := json.Marshal(events[i])
		if err != nil {
			return err
		}
		if events[i].Hash, err = EventHash(raw); err != nil {
			return err
		}
		prev = events[i].Hash
	}
	return nil
}

// CheckChain verifies the hash chain over the raw events array of an
// evidence.json document.
func CheckChain(rawEvidence []byte) error {
	var doc struct {
		Events []json.RawMessage `json:"events"`
	}
	if err := json.Unmarshal(rawEvidence, &doc); err != nil {
		return err
	}
	if len(doc.Events) == 0 {
		return fmt.Errorf("no events")
	}
	prev := GenesisPrevHash
	for i, raw := range doc.Events {
		var e struct {
			Seq      int64  `json:"seq"`
			PrevHash string `json:"prev_hash"`
			Hash     string `json:"hash"`
		}
		if err := json.Unmarshal(raw, &e); err != nil {
			return fmt.Errorf("event %d: %w", i+1, err)
		}
		if e.Seq != int64(i+1) {
			return fmt.Errorf("event %d: seq is %d", i+1, e.Seq)
		}
		if e.PrevHash != prev {
			return fmt.Errorf("event %d: prev_hash does not match the hash of event %d", e.Seq, e.Seq-1)
		}
		h, err := EventHash(raw)
		if err != nil {
			return fmt.Errorf("event %d: %w", e.Seq, err)
		}
		if h != e.Hash {
			return fmt.Errorf("event %d: hash does not match its content", e.Seq)
		}
		prev = e.Hash
	}
	return nil
}
