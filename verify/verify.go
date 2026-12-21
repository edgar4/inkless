// Package verify checks an Inkless evidence package or sealed PDF offline.
// It makes no network calls. Each check is reported separately; see
// docs/verification.md.
package verify

import (
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/edgar4/inkless/evidence"
)

// Status is the outcome of a check or of a whole report.
type Status string

// Check outcomes. A check is Indeterminate when it could not be decided with
// the configured trust anchors and inputs, for example because no root is
// pinned or the evidence package is absent.
const (
	// Passed means the check succeeded.
	Passed Status = "passed"
	// Failed means the check found a defect or tampering.
	Failed Status = "failed"
	// Indeterminate means the check could neither pass nor fail.
	Indeterminate Status = "indeterminate"
)

// Names of the checks in a Report.
const (
	// CheckPackage covers the manifest and the package's file set.
	CheckPackage = "package"
	// CheckEvidence covers the event hash chain and the evidence signature.
	CheckEvidence = "evidence"
	// CheckDocument covers the integrity of the original and final PDFs.
	CheckDocument = "document"
	// CheckSeal covers the PDF's cryptographic seal and its certificate.
	CheckSeal = "seal"
	// CheckAttribution covers the recorded consent and challenge per signer.
	CheckAttribution = "attribution"
	// CheckTimestamp covers the RFC 3161 timestamp over the evidence
	// signature.
	CheckTimestamp = "timestamp"
)

// Check is the result of one verification step.
type Check struct {
	// Name is one of the Check* constants.
	Name   string `json:"name"`
	Status Status `json:"status"`
	// Reason explains Status in one line.
	Reason string `json:"reason"`
	// Details holds per-item findings, such as one line per signer.
	Details []string `json:"details,omitempty"`
}

// Report is the result of verifying one input.
type Report struct {
	// Input is "package" or "pdf".
	Input string `json:"input"`
	// Result is Failed if any check failed, otherwise Indeterminate if any
	// check was indeterminate, otherwise Passed.
	Result Status  `json:"result"`
	Checks []Check `json:"checks"`
}

// Options carries the verifier's trust configuration. A missing anchor makes
// the checks that need it Indeterminate rather than Passed. Options are
// read-only during verification.
type Options struct {
	// KeyListRoot is the pinned RFC 7638 thumbprint (base64url) of the
	// key-list root key.
	KeyListRoot string
	// KeyLists are additional signed key lists, such as a newer keys.json
	// that marks a key compromised. The newest valid list wins.
	KeyLists [][]byte
	// SealRoots are the trust anchors for the PDF seal certificate.
	SealRoots *x509.CertPool
	// TSARoots are the trust anchors for timestamp authority certificates.
	TSARoots *x509.CertPool
	// Limits bounds package extraction; the zero value selects
	// evidence.DefaultLimits.
	Limits evidence.Limits
}

// Get returns the check with the given name, or the zero Check if there is
// none.
func (r *Report) Get(name string) Check {
	for _, c := range r.Checks {
		if c.Name == name {
			return c
		}
	}
	return Check{}
}

// Failed reports whether the overall result is Failed.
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

// Package verifies an evidence.zip. It never panics on malformed input; an
// unreadable package yields a Failed package check and Indeterminate rest.
func Package(zipData []byte, opts Options) *Report { //nolint:gocritic // hugeParam: exported signature is public API and used by other packages
	limits := opts.Limits
	if limits.MaxFiles == 0 {
		limits = evidence.DefaultLimits
	}
	files, err := evidence.ReadZip(zipData, limits)
	if err != nil {
		why := "Inkless could not read the evidence package."
		return newReport("package",
			check(CheckPackage, Failed, "%v", err),
			check(CheckEvidence, Indeterminate, "%s", why),
			check(CheckDocument, Indeterminate, "%s", why),
			check(CheckSeal, Indeterminate, "%s", why),
			check(CheckAttribution, Indeterminate, "%s", why),
			check(CheckTimestamp, Indeterminate, "%s", why))
	}

	ev, evErr := parseEvidence(files[evidence.FileEvidence])
	ts, tsTime := checkTimestamp(files, &opts)
	keys := selectKeyList(files[evidence.FileKeyList], &opts)
	seal, _ := checkSeal(files[evidence.FileFinal], &opts, pemCerts(files[evidence.FileSealChain]), keys)
	return newReport("package",
		checkPackage(files, ev),
		checkEvidence(files, ev, evErr, keys, tsTime),
		checkDocument(files, ev),
		seal,
		checkAttribution(ev),
		ts)
}

// PDF verifies a sealed PDF on its own. Without the evidence package,
// attribution and the evidence timestamp are indeterminate. The seal key is
// bound to a key list only if opts.KeyLists supplies one; otherwise the seal
// reason says the binding was not checked, and a seal key marked compromised
// would go unnoticed. It never panics
// on malformed input.
func PDF(pdf []byte, opts Options) *Report { //nolint:gocritic // hugeParam: exported signature is public API and used by other packages
	seal, integrity := checkSeal(pdf, &opts, nil, selectKeyList(nil, &opts))
	why := "This check needs evidence.zip."
	return newReport("pdf",
		check(CheckPackage, Indeterminate, "%s", why),
		check(CheckEvidence, Indeterminate, "%s", why),
		integrity,
		seal,
		check(CheckAttribution, Indeterminate, "%s The PDF alone cannot confirm who signed.", why),
		check(CheckTimestamp, Indeterminate, "%s See the seal check for the PDF timestamp.", why))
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

// WriteText writes a human-readable report to w.
func (r *Report) WriteText(w io.Writer) error {
	var b strings.Builder
	fmt.Fprintf(&b, "Inkless verification (%s)\n", r.Input)
	for _, c := range r.Checks {
		fmt.Fprintf(&b, "  %-12s %-14s %s\n", c.Name, c.Status, c.Reason)
		for _, d := range c.Details {
			fmt.Fprintf(&b, "  %-12s %-14s - %s\n", "", "", d)
		}
	}
	fmt.Fprintf(&b, "Result: %s\n", r.Result)
	if _, err := io.WriteString(w, b.String()); err != nil {
		return fmt.Errorf("write report: %w", err)
	}
	return nil
}

func fmtTime(t time.Time) string { return t.UTC().Format(time.RFC3339) }
