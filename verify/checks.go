package verify

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/gowebpki/jcs"

	"github.com/edgar4/inkless/evidence"
)

func parseEvidence(raw []byte) (*evidence.Evidence, error) {
	if raw == nil {
		return nil, fmt.Errorf("%s missing", evidence.FileEvidence)
	}
	var ev evidence.Evidence
	if err := json.Unmarshal(raw, &ev); err != nil {
		return nil, fmt.Errorf("%s: %w", evidence.FileEvidence, err)
	}
	return &ev, nil
}

func checkPackage(files map[string][]byte, ev *evidence.Evidence) Check {
	raw, ok := files[evidence.FileManifest]
	if !ok {
		return check(CheckPackage, Failed, "%s missing", evidence.FileManifest)
	}
	var m evidence.Manifest
	if err := json.Unmarshal(raw, &m); err != nil {
		return check(CheckPackage, Failed, "%s: %v", evidence.FileManifest, err)
	}
	if m.Format != evidence.Format && m.Format != "inkless-evidence/1" {
		return check(CheckPackage, Failed, "unknown format %q", m.Format)
	}
	var problems []string
	for _, name := range evidence.RequiredFiles {
		if _, ok := files[name]; !ok {
			problems = append(problems, name+" missing")
		}
	}
	for name, b := range files {
		if name == evidence.FileManifest {
			continue
		}
		want, listed := m.Files[name]
		switch {
		case !listed:
			problems = append(problems, name+" not listed in manifest")
		case want != evidence.SHA256Hex(b):
			problems = append(problems, name+" digest does not match manifest")
		}
	}
	for name := range m.Files {
		if _, ok := files[name]; !ok && name != evidence.FileManifest {
			problems = append(problems, name+" listed but absent")
		}
	}
	if ev != nil && ev.Format != m.Format {
		problems = append(problems, "manifest format differs from evidence")
	}
	if ev != nil && ev.Request.ID != m.RequestID {
		problems = append(problems, "manifest request_id differs from evidence")
	}
	if len(problems) > 0 {
		return check(CheckPackage, Failed, "%s", strings.Join(problems, "; "))
	}
	return check(CheckPackage, Passed, "manifest digests match for %d files", len(m.Files))
}

func checkTimestamp(files map[string][]byte, opts *Options) (Check, *time.Time) {
	tsr, ok := files[evidence.FileTimestamp]
	if !ok {
		return check(CheckTimestamp, Failed, "%s missing", evidence.FileTimestamp), nil
	}
	st, t, why := checkToken(tsr, files[evidence.FileJWS], opts.TSARoots)
	c := check(CheckTimestamp, st, "token over SHA-256(%s): %s", evidence.FileJWS, why)
	if st != Passed {
		return c, nil
	}
	return c, &t
}

func checkEvidence(files map[string][]byte, ev *evidence.Evidence, evErr error, keys keyList, tsTime *time.Time) Check {
	fail := func(f string, a ...any) Check { return check(CheckEvidence, Failed, f, a...) }
	if evErr != nil {
		return fail("%v", evErr)
	}
	raw := files[evidence.FileEvidence]
	if ev.Format != evidence.Format && ev.Format != "inkless-evidence/1" {
		return fail("unknown format %q", ev.Format)
	}
	if canon, err := jcs.Transform(raw); err != nil || !bytes.Equal(canon, raw) {
		return fail("%s is not RFC 8785 canonical JSON", evidence.FileEvidence)
	}
	if err := evidence.CheckChain(raw); err != nil {
		return fail("event hash chain broken: %v", err)
	}
	jwsRaw, ok := files[evidence.FileJWS]
	if !ok {
		return fail("%s missing", evidence.FileJWS)
	}
	obj, err := jose.ParseDetached(string(jwsRaw), raw, []jose.SignatureAlgorithm{jose.ES256})
	if err != nil {
		return fail("%s: %v", evidence.FileJWS, err)
	}
	kid := obj.Signatures[0].Header.KeyID
	if keys.err != nil {
		return fail("%v", keys.err)
	}
	trusted := keys.trusted
	key := keys.list.Find(kid)
	if key == nil {
		return fail("kid %q is not in the key list", kid)
	}
	if key.Alg != string(jose.ES256) {
		return fail("kid %q has algorithm %q, want ES256", kid, key.Alg)
	}
	if _, err := obj.Verify(&key.PublicKey); err != nil {
		return fail("JWS does not verify under kid %q", kid)
	}
	if !trusted {
		return check(CheckEvidence, Indeterminate, "hash chain intact; JWS valid under kid %q, but no key-list root is pinned", kid)
	}
	switch {
	case tsTime != nil:
		if err := key.ValidAt(*tsTime); err != nil {
			return fail("at timestamp %s: %v", fmtTime(*tsTime), err)
		}
		return check(CheckEvidence, Passed, "hash chain intact (%d events); JWS valid under kid %q at timestamp %s", len(ev.Events), kid, fmtTime(*tsTime))
	case key.CompromisedAt != nil:
		return check(CheckEvidence, Indeterminate, "JWS valid under kid %q, but the key is marked compromised and no trusted timestamp shows the evidence predates it", kid)
	default:
		if err := key.ValidAt(ev.CreatedAt); err != nil {
			return fail("at created_at %s: %v", fmtTime(ev.CreatedAt), err)
		}
		return check(CheckEvidence, Passed, "hash chain intact (%d events); JWS valid under kid %q at created_at %s (no trusted timestamp)", len(ev.Events), kid, fmtTime(ev.CreatedAt))
	}
}

var errNoKeyList = errors.New("no key list")

// keyList is the key list a verification runs against.
type keyList struct {
	list *evidence.KeyList
	// trusted reports whether a root is pinned and signed every list.
	trusted bool
	err     error
}

// selectKeyList returns the newest key list among the embedded one and those
// supplied in opts. Every list must verify; when a root is pinned every list
// must be signed by it. err is errNoKeyList when there is none.
func selectKeyList(embedded []byte, opts *Options) keyList {
	var best *evidence.KeyList
	for i, data := range append([][]byte{embedded}, opts.KeyLists...) {
		name := "embedded key list"
		if i > 0 {
			name = fmt.Sprintf("supplied key list %d", i)
		}
		if data == nil {
			continue
		}
		kl, tp, err := evidence.ParseKeyList(data)
		if err != nil {
			return keyList{err: fmt.Errorf("%s: %w", name, err)}
		}
		if opts.KeyListRoot != "" && tp != opts.KeyListRoot {
			return keyList{err: fmt.Errorf("%s is not signed by the pinned root", name)}
		}
		if best == nil || kl.IssuedAt.After(best.IssuedAt) {
			best = kl
		}
	}
	if best == nil {
		return keyList{err: errNoKeyList}
	}
	return keyList{list: best, trusted: opts.KeyListRoot != ""}
}

func checkDocument(files map[string][]byte, ev *evidence.Evidence) Check {
	if ev == nil {
		return check(CheckDocument, Indeterminate, "evidence unreadable, so D0 and D1 are unknown")
	}
	orig, okO := files[evidence.FileOriginal]
	final, okF := files[evidence.FileFinal]
	if !okO || !okF {
		return check(CheckDocument, Failed, "original.pdf or final.pdf missing")
	}
	d := ev.Document
	var problems []string
	if evidence.SHA256Hex(orig) != d.SHA256 || int64(len(orig)) != d.Size {
		problems = append(problems, "SHA-256(original.pdf) does not equal D0")
	}
	if d.OriginalRevisionLength != int64(len(orig)) || !bytes.HasPrefix(final, orig) {
		problems = append(problems, "final.pdf does not start with the original bytes")
	}
	if evidence.SHA256Hex(final) != d.FinalSHA256 || int64(len(final)) != d.FinalSize {
		problems = append(problems, "SHA-256(final.pdf) does not equal D1")
	}
	if len(problems) > 0 {
		return check(CheckDocument, Failed, "%s", strings.Join(problems, "; "))
	}
	return check(CheckDocument, Passed, "original matches D0, final extends it and matches D1")
}

func checkAttribution(ev *evidence.Evidence) Check {
	if ev == nil {
		return check(CheckAttribution, Indeterminate, "evidence unreadable")
	}
	if len(ev.Signers) == 0 {
		return check(CheckAttribution, Failed, "evidence lists no signers")
	}
	var problems, details []string
	for _, s := range ev.Signers {
		var signed *evidence.Event
		for i := range ev.Events {
			if ev.Events[i].Type == evidence.EventSignerSigned && ev.Events[i].Signer == s.Ref {
				signed = &ev.Events[i]
			}
		}
		if signed == nil {
			problems = append(problems, fmt.Sprintf("signer %q has no %s event", s.Ref, evidence.EventSignerSigned))
			continue
		}
		var d evidence.SignedData
		if err := json.Unmarshal(signed.Data, &d); err != nil {
			problems = append(problems, fmt.Sprintf("signer %q: unreadable event data", s.Ref))
			continue
		}
		var miss []string
		if d.DocumentSHA256 != ev.Document.SHA256 {
			miss = append(miss, "not bound to D0")
		}
		if !d.Consent.Accepted || d.Consent.Version != ev.Consent.Version {
			miss = append(miss, "no consent to version "+ev.Consent.Version)
		}
		if d.Challenge.Result != evidence.ChallengePassed {
			miss = append(miss, "no passed challenge")
		}
		if len(miss) > 0 {
			problems = append(problems, fmt.Sprintf("signer %q: %s", s.Ref, strings.Join(miss, ", ")))
			continue
		}
		var a struct {
			Method  string `json:"method"`
			Subject string `json:"subject"`
		}
		_ = json.Unmarshal(d.Assertion, &a)
		details = append(details, fmt.Sprintf("%s (%s <%s>): event %d at %s; consent %s accepted; %s %s after %d attempt(s); application assertion method %q",
			s.Ref, s.Name, s.Email, signed.Seq, fmtTime(signed.At), d.Consent.Version, d.Challenge.Method, d.Challenge.Result, d.Challenge.Attempts, a.Method))
	}
	if len(problems) > 0 {
		return Check{Name: CheckAttribution, Status: Failed, Reason: strings.Join(problems, "; "), Details: details}
	}
	return Check{
		Name: CheckAttribution, Status: Passed, Details: details,
		Reason: fmt.Sprintf("%d of %d signers have a signed event bound to D0 with consent and a passed challenge (recorded evidence, not proof of identity)", len(details), len(ev.Signers)),
	}
}
