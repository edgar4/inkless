package verify_test

import (
	"bytes"
	"context"
	"encoding/json"
	"sync"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"

	"github.com/edgar4/inkless/evidence"
	"github.com/edgar4/inkless/internal/devpki"
	"github.com/edgar4/inkless/internal/fixture"
	"github.com/edgar4/inkless/internal/pack"
	"github.com/edgar4/inkless/verify"
)

var (
	pkiOnce sync.Once
	pki     *devpki.Set
	pkiErr  error
)

func build(t *testing.T, f fixture.Faults) *fixture.Fixture {
	t.Helper()
	pkiOnce.Do(func() { pki, pkiErr = devpki.New(time.Now()) })
	if pkiErr != nil {
		t.Fatal(pkiErr)
	}
	fx, err := fixture.Build(context.Background(), pki, f)
	if err != nil {
		t.Fatal(err)
	}
	return fx
}

func trust(fx *fixture.Fixture) verify.Options {
	return verify.Options{KeyListRoot: fx.RootThumbprint, SealRoots: fx.SealRoots, TSARoots: fx.TSARoots}
}

// rewrite changes one file in the package and recomputes the manifest, as an
// attacker would, since the manifest itself is not signed.
func rewrite(t *testing.T, zip []byte, name string, fn func([]byte) []byte) []byte {
	t.Helper()
	files, err := evidence.ReadZip(zip, evidence.DefaultLimits)
	if err != nil {
		t.Fatal(err)
	}
	var m evidence.Manifest
	if err := json.Unmarshal(files[evidence.FileManifest], &m); err != nil {
		t.Fatal(err)
	}
	files[name] = fn(append([]byte{}, files[name]...))
	if files[evidence.FileManifest], err = pack.NewManifest(m.RequestID, files); err != nil {
		t.Fatal(err)
	}
	out, err := pack.WriteZip(files)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func flipByte(at func([]byte) int) func([]byte) []byte {
	return func(b []byte) []byte { b[at(b)] ^= 0x01; return b }
}

func inText(b []byte) int { return bytes.Index(b, []byte("Synthetic agreement")) + 2 }

func replace(old, new string) func([]byte) []byte {
	return func(b []byte) []byte { return bytes.Replace(b, []byte(old), []byte(new), 1) }
}

// expect asserts the status of every check; unnamed checks must pass.
func expect(t *testing.T, r *verify.Report, want map[string]verify.Status) {
	t.Helper()
	for _, c := range r.Checks {
		w, ok := want[c.Name]
		if !ok {
			w = verify.Passed
		}
		if c.Status != w {
			t.Errorf("%s: got %s (%s), want %s", c.Name, c.Status, c.Reason, w)
		}
	}
	if t.Failed() {
		var buf bytes.Buffer
		_ = r.WriteText(&buf)
		t.Log("\n" + buf.String())
	}
}

func TestPackage(t *testing.T) {
	valid := build(t, fixture.Faults{})
	F, I := verify.Failed, verify.Indeterminate

	cases := []struct {
		name string
		zip  []byte
		opts verify.Options
		want map[string]verify.Status
	}{
		{"valid", valid.Zip, trust(valid), nil},
		{
			"original byte changed", rewrite(t, valid.Zip, evidence.FileOriginal, flipByte(inText)), trust(valid),
			map[string]verify.Status{verify.CheckDocument: F},
		},
		// Every byte of final.pdf is covered by both D1 and the seal.
		{
			"final byte changed", rewrite(t, valid.Zip, evidence.FileFinal, flipByte(inText)), trust(valid),
			map[string]verify.Status{verify.CheckDocument: F, verify.CheckSeal: F},
		},
		{
			"edited event", rewrite(t, valid.Zip, evidence.FileEvidence, replace("203.0.113.10", "203.0.113.99")), trust(valid),
			map[string]verify.Status{verify.CheckEvidence: F},
		},
		{
			"broken chain", build(t, fixture.Faults{BreakChain: true}).Zip, trust(valid),
			map[string]verify.Status{verify.CheckEvidence: F},
		},
		{
			"wrong key", build(t, fixture.Faults{WrongKey: true}).Zip, trust(valid),
			map[string]verify.Status{verify.CheckEvidence: F},
		},
		{
			"bad timestamp", build(t, fixture.Faults{BadTimestamp: true}).Zip, trust(valid),
			map[string]verify.Status{verify.CheckTimestamp: F},
		},
		{
			"missing signature", build(t, fixture.Faults{MissingSignature: true}).Zip, trust(valid),
			map[string]verify.Status{verify.CheckAttribution: F},
		},
		{
			"unlisted file", rewriteNoManifest(t, valid.Zip, "extra.txt", []byte("x")), trust(valid),
			map[string]verify.Status{verify.CheckPackage: F},
		},
		{
			"other pinned root", valid.Zip, func() verify.Options { o := trust(valid); o.KeyListRoot = "AAAA"; return o }(),
			map[string]verify.Status{verify.CheckEvidence: F},
		},
		{
			"no trust data", valid.Zip,
			verify.Options{},
			map[string]verify.Status{verify.CheckEvidence: I, verify.CheckSeal: I, verify.CheckTimestamp: I},
		},
		{
			"only TSA anchors missing", valid.Zip, func() verify.Options { o := trust(valid); o.TSARoots = nil; return o }(),
			map[string]verify.Status{verify.CheckSeal: I, verify.CheckTimestamp: I},
		},
		{
			"seal anchor is wrong", valid.Zip, func() verify.Options { o := trust(valid); o.SealRoots = valid.TSARoots; return o }(),
			map[string]verify.Status{verify.CheckSeal: F},
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := verify.Package(c.zip, c.opts)
			expect(t, r, c.want)
			if got := r.Failed(); got != (len(c.want) > 0 && hasFailed(c.want)) {
				t.Errorf("Failed() = %v", got)
			}
		})
	}
}

func hasFailed(m map[string]verify.Status) bool {
	for _, s := range m {
		if s == verify.Failed {
			return true
		}
	}
	return false
}

func rewriteNoManifest(t *testing.T, zip []byte, name string, b []byte) []byte {
	t.Helper()
	files, err := evidence.ReadZip(zip, evidence.DefaultLimits)
	if err != nil {
		t.Fatal(err)
	}
	files[name] = b
	out, err := pack.WriteZip(files)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestCompromisedKey(t *testing.T) {
	fx := build(t, fixture.Faults{})
	badTS := build(t, fixture.Faults{BadTimestamp: true})
	list := func(compromisedAt time.Time) []byte {
		b, err := pack.SignKeyList(fx.PKI.KeyListRoot, evidence.KeyList{
			IssuedAt: fx.Now.Add(2 * time.Hour),
			Keys: []evidence.Key{{
				KID: fixture.EvidenceKID, Alg: string(jose.ES256), PublicKey: jose.JSONWebKey{Key: fx.PKI.EvidenceKey.Public()},
				NotBefore: fx.Now.Add(-time.Hour), Status: evidence.KeyCompromised, CompromisedAt: &compromisedAt,
			}},
		})
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	with := func(zip []byte, kl []byte) *verify.Report {
		o := trust(fx)
		o.KeyLists = [][]byte{kl}
		return verify.Package(zip, o)
	}
	F, I := verify.Failed, verify.Indeterminate

	t.Run("compromised after timestamp", func(t *testing.T) {
		expect(t, with(fx.Zip, list(fx.Now.Add(time.Hour))), nil)
	})
	t.Run("compromised before timestamp", func(t *testing.T) {
		expect(t, with(fx.Zip, list(fx.Now.Add(-30*time.Minute))), map[string]verify.Status{verify.CheckEvidence: F})
	})
	t.Run("compromised and timestamp untrusted", func(t *testing.T) {
		expect(t, with(badTS.Zip, list(fx.Now.Add(time.Hour))), map[string]verify.Status{verify.CheckEvidence: I, verify.CheckTimestamp: F})
	})
	t.Run("supplied list from another root", func(t *testing.T) {
		other, err := devpki.New(time.Now())
		if err != nil {
			t.Fatal(err)
		}
		kl, err := pack.SignKeyList(other.KeyListRoot, evidence.KeyList{IssuedAt: fx.Now})
		if err != nil {
			t.Fatal(err)
		}
		expect(t, with(fx.Zip, kl), map[string]verify.Status{verify.CheckEvidence: F})
	})
}

func TestPDFOnly(t *testing.T) {
	fx := build(t, fixture.Faults{})
	F, I := verify.Failed, verify.Indeterminate
	noEvidence := map[string]verify.Status{verify.CheckPackage: I, verify.CheckEvidence: I, verify.CheckAttribution: I, verify.CheckTimestamp: I}
	with := func(extra map[string]verify.Status) map[string]verify.Status {
		m := map[string]verify.Status{}
		for k, v := range noEvidence {
			m[k] = v
		}
		for k, v := range extra {
			m[k] = v
		}
		return m
	}

	t.Run("sealed", func(t *testing.T) {
		expect(t, verify.PDF(fx.Final, trust(fx)), noEvidence)
	})
	t.Run("byte changed", func(t *testing.T) {
		b := flipByte(inText)(append([]byte{}, fx.Final...))
		expect(t, verify.PDF(b, trust(fx)), with(map[string]verify.Status{verify.CheckDocument: F, verify.CheckSeal: F}))
	})
	t.Run("bytes appended", func(t *testing.T) {
		b := append(append([]byte{}, fx.Final...), []byte("\n% appended\n")...)
		expect(t, verify.PDF(b, trust(fx)), with(map[string]verify.Status{verify.CheckDocument: F, verify.CheckSeal: F}))
	})
	t.Run("unsigned", func(t *testing.T) {
		expect(t, verify.PDF(fx.Original, trust(fx)), with(map[string]verify.Status{verify.CheckDocument: I, verify.CheckSeal: F}))
	})
	t.Run("not a PDF", func(t *testing.T) {
		r := verify.PDF([]byte("hello"), trust(fx))
		if !r.Failed() {
			t.Fatal("want failed")
		}
	})
}

func TestUnreadablePackage(t *testing.T) {
	r := verify.Package([]byte("not a zip"), verify.Options{})
	if r.Get(verify.CheckPackage).Status != verify.Failed || !r.Failed() {
		t.Fatal("want package failed")
	}
}
