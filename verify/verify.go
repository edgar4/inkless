// Package verify checks an Inkless evidence package or sealed PDF offline.
// It makes no network calls. Each check is reported separately; see
// docs/verification.md.
package verify

import (
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"io"
	"time"

	"github.com/edgar4/inkless/evidence"
)

type Status string

const (
	Passed        Status = "passed"
	Failed        Status = "failed"
	Indeterminate Status = "indeterminate"
)

const (
	CheckPackage     = "package"
	CheckEvidence    = "evidence"
	CheckDocument    = "document"
	CheckSeal        = "seal"
	CheckAttribution = "attribution"
	CheckTimestamp   = "timestamp"
)

type Check struct {
	Name    string   `json:"name"`
	Status  Status   `json:"status"`
	Reason  string   `json:"reason"`
	Details []string `json:"details,omitempty"`
}

type Report struct {
	Input  string  `json:"input"`
	Result Status  `json:"result"`
	Checks []Check `json:"checks"`
}

// Options carries the verifier's trust configuration. A nil or empty anchor
// makes the checks that need it indeterminate.
type Options struct {
	// KeyListRoot is the pinned RFC 7638 thumbprint (base64url) of the
	// key-list root key.
	KeyListRoot string
	// KeyLists are additional signed key lists, such as a newer keys.json
	// that marks a key compromised. The newest valid list wins.
	KeyLists  [][]byte
	SealRoots *x509.CertPool
	TSARoots  *x509.CertPool
	Limits    evidence.Limits
}

func (r *Report) Get(name string) Check {
	for _, c := range r.Checks {
		if c.Name == name {
			return c
		}
	}
	return Check{}
}

func (r *Report) Failed() bool { return r.Result == Failed }

func newReport(input string, checks ...Check) *Report {
	r := &Report{Input: input, Result: Passed, Checks: checks}
	for _, c := range checks {
		switch {
		case c.Status == Failed:
			r.Result = Failed
		case c.Status == Indeterminate && r.Result == Passed:
			r.Result = Indeterminate
		}
	}
	return r
}

func check(name string, s Status, format string, a ...any) Check {
	return Check{Name: name, Status: s, Reason: fmt.Sprintf(format, a...)}
}

// Package verifies an evidence.zip.
func Package(zipData []byte, opts Options) *Report {
	limits := opts.Limits
	if limits.MaxFiles == 0 {
		limits = evidence.DefaultLimits
	}
	files, err := evidence.ReadZip(zipData, limits)
	if err != nil {
		why := "package unreadable"
		return newReport("package",
			check(CheckPackage, Failed, "%v", err),
			check(CheckEvidence, Indeterminate, "%s", why),
			check(CheckDocument, Indeterminate, "%s", why),
			check(CheckSeal, Indeterminate, "%s", why),
			check(CheckAttribution, Indeterminate, "%s", why),
			check(CheckTimestamp, Indeterminate, "%s", why))
	}

	ev, evErr := parseEvidence(files[evidence.FileEvidence])
	ts, tsTime := checkTimestamp(files, opts)
	seal, _ := checkSeal(files[evidence.FileFinal], opts, pemCerts(files[evidence.FileSealChain]))
	return newReport("package",
		checkPackage(files, ev),
		checkEvidence(files, ev, evErr, opts, tsTime),
		checkDocument(files, ev),
		seal,
		checkAttribution(ev),
		ts)
}

// PDF verifies a sealed PDF on its own. Without the evidence package,
// attribution and the evidence timestamp are indeterminate.
func PDF(pdf []byte, opts Options) *Report {
	seal, integrity := checkSeal(pdf, opts, nil)
	why := "no evidence package"
	return newReport("pdf",
		check(CheckPackage, Indeterminate, "%s", why),
		check(CheckEvidence, Indeterminate, "%s", why),
		integrity,
		seal,
		check(CheckAttribution, Indeterminate, "%s: the PDF alone does not show who signed", why),
		check(CheckTimestamp, Indeterminate, "%s; the seal's signature timestamp is reported under seal", why))
}

func pemCerts(b []byte) []*x509.Certificate {
	var out []*x509.Certificate
	for {
		var blk *pem.Block
		blk, b = pem.Decode(b)
		if blk == nil {
			return out
		}
		if c, err := x509.ParseCertificate(blk.Bytes); err == nil {
			out = append(out, c)
		}
	}
}

// WriteText writes a human-readable report.
func (r *Report) WriteText(w io.Writer) error {
	if _, err := fmt.Fprintf(w, "Inkless verification (%s)\n", r.Input); err != nil {
		return err
	}
	for _, c := range r.Checks {
		fmt.Fprintf(w, "  %-12s %-14s %s\n", c.Name, c.Status, c.Reason)
		for _, d := range c.Details {
			fmt.Fprintf(w, "  %-12s %-14s - %s\n", "", "", d)
		}
	}
	_, err := fmt.Fprintf(w, "Result: %s\n", r.Result)
	return err
}

func fmtTime(t time.Time) string { return t.UTC().Format(time.RFC3339) }
