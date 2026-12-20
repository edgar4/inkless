// Package evidence defines the Inkless evidence package (evidence.zip):
// its types, canonicalisation, event hash chain, key list and builder.
// See docs/evidence-format.md.
package evidence

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/gowebpki/jcs"
)

// Format identifies the evidence package format; it is the value of
// Evidence.Format and Manifest.Format.
const Format = "inkless-evidence/2"

// Entry names of a package.
const (
	FileManifest  = "manifest.json"
	FileOriginal  = "original.pdf"
	FileFinal     = "final.pdf"
	FileEvidence  = "evidence.json"
	FileJWS       = "evidence.jws"
	FileTimestamp = "evidence.tsr"
	FileKeyList   = "keys/keys.json"
	FileSealChain = "keys/seal-chain.pem"
)

const (
	// GenesisPrevHash is the PrevHash of the first event: 64 hex zeros.
	GenesisPrevHash = "0000000000000000000000000000000000000000000000000000000000000000"
	// ChallengeEmail is the Challenge.Method of an email code challenge.
	ChallengeEmail = "email_code"
	// ChallengePassed is the Challenge.Result of a challenge the signer passed.
	ChallengePassed = "passed"
	// EventSignerSigned is the Type of the event recording a signature; its
	// Data is a SignedData.
	EventSignerSigned = "signer.signed"
)

// RequiredFiles lists every file of a v1 package other than the manifest.
var RequiredFiles = []string{FileOriginal, FileFinal, FileEvidence, FileJWS, FileTimestamp, FileKeyList, FileSealChain}

// Evidence is the content of evidence.json: what was recorded about a signing
// request. It states what the application and signers did; it does not prove
// who a person is.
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

// Application identifies the application that created the request.
type Application struct {
	Name string `json:"name"`
}

// Request describes the signing request.
type Request struct {
	ID string `json:"id"`
	// ExternalRef is the application's own reference; empty when not given.
	ExternalRef string `json:"external_ref"`
	// Routing is "parallel" or "sequential".
	Routing   string    `json:"routing"`
	Assurance string    `json:"assurance"`
	ExpiresAt time.Time `json:"expires_at"`
}

// Document holds the digests that bind the evidence to the PDFs.
type Document struct {
	// SHA256 is D0: the lowercase hex SHA-256 of original.pdf.
	SHA256 string `json:"sha256"`
	// Size is the length of original.pdf in bytes.
	Size  int64 `json:"size"`
	Pages int   `json:"pages"`
	// OriginalRevisionLength is the number of leading bytes of final.pdf that
	// equal original.pdf.
	OriginalRevisionLength int64 `json:"original_revision_length"`
	// FinalSHA256 is D1: the lowercase hex SHA-256 of final.pdf.
	FinalSHA256 string `json:"final_sha256"`
	// FinalSize is the length of final.pdf in bytes.
	FinalSize int64 `json:"final_size"`
}

// Signer is a person asked to sign, as given by the application.
type Signer struct {
	Ref   string `json:"ref"`
	Name  string `json:"name"`
	Email string `json:"email"`
	Order int    `json:"order"`
}

// Consent is the consent text shown to signers.
type Consent struct {
	Version string `json:"version"`
	// Text is the full text as shown.
	Text string `json:"text"`
}

// Event is one entry of the hash-chained event log.
type Event struct {
	// Seq starts at 1 and increases by 1 with no gaps.
	Seq  int64     `json:"seq"`
	Type string    `json:"type"`
	At   time.Time `json:"at"`
	// Signer is the Signer.Ref the event concerns, if any.
	Signer string `json:"signer,omitempty"`
	// Data is the event-specific JSON; see SignedData for signer.signed.
	Data json.RawMessage `json:"data,omitempty"`
	// PrevHash is the Hash of the previous event, or GenesisPrevHash.
	PrevHash string `json:"prev_hash"`
	// Hash is the lowercase hex SHA-256 over the canonical event without this
	// member; see EventHash.
	Hash string `json:"hash,omitempty"`
}

// SignedData is the data of a signer.signed event.
type SignedData struct {
	Drawing [][][]int `json:"drawing,omitempty"`
	// DocumentSHA256 is the D0 the signer signed; it must equal
	// Document.SHA256.
	DocumentSHA256 string        `json:"document_sha256"`
	Consent        ConsentRecord `json:"consent"`
	Challenge      Challenge     `json:"challenge"`
	// Assertion is the application's assertion about the signer, stored as
	// received.
	Assertion json.RawMessage `json:"assertion"`
	IP        string          `json:"ip"`
	UserAgent string          `json:"user_agent"`
}

// ConsentRecord records the consent a signer gave.
type ConsentRecord struct {
	Version  string `json:"version"`
	Accepted bool   `json:"accepted"`
}

// Challenge records the signer authentication challenge.
type Challenge struct {
	// Method is ChallengeEmail or "app_session".
	Method string `json:"method"`
	// Result is ChallengePassed when the signer passed.
	Result string `json:"result"`
	// Attempts is the number of tries the signer made.
	Attempts int `json:"attempts"`
}

// Canonical returns the RFC 8785 (JCS) form of v's JSON encoding.
func Canonical(v any) ([]byte, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return nil, fmt.Errorf("encode json: %w", err)
	}
	c, err := jcs.Transform(b)
	if err != nil {
		return nil, fmt.Errorf("canonicalise json: %w", err)
	}
	return c, nil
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
		return "", fmt.Errorf("decode event: %w", err)
	}
	delete(m, "hash")
	c, err := Canonical(m)
	if err != nil {
		return "", err
	}
	return SHA256Hex(c), nil
}

// CheckChain verifies the hash chain over the events array of a raw
// evidence.json document: sequence numbers, prev_hash links and each hash.
// It does not check the document signature.
func CheckChain(rawEvidence []byte) error {
	var doc struct {
		Events []json.RawMessage `json:"events"`
	}
	if err := json.Unmarshal(rawEvidence, &doc); err != nil {
		return fmt.Errorf("decode evidence: %w", err)
	}
	if len(doc.Events) == 0 {
		return errors.New("no events")
	}
	prev := GenesisPrevHash
	for i, raw := range doc.Events {
		var e struct {
			Seq      int64  `json:"seq"`
			PrevHash string `json:"prev_hash"`
			Hash     string `json:"hash"`
		}
		if err := json.Unmarshal(raw, &e); err != nil {
			return fmt.Errorf("event %d: decode: %w", i+1, err)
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
