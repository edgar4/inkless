package seal_test

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/asn1"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/digitorus/pdf"
	"github.com/digitorus/pdfsign/verify"
	"github.com/digitorus/pkcs7"

	"github.com/edgar4/inkless/internal/devpki"
	"github.com/edgar4/inkless/internal/fixture"
	"github.com/edgar4/inkless/internal/seal"
)

// TestSeal seals a synthetic PDF with a timestamped CMS signature and checks
// it with pdfsign's verifier, and with qpdf and pdfsig when
// INKLESS_EXTERNAL_VALIDATORS=1, as independent checks.
func TestSeal(t *testing.T) {
	now := time.Now()
	pki, err := devpki.New(now)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(devpki.TSAHandler(pki.TSA, time.Now))
	defer srv.Close()

	original := fixture.SyntheticPDF("Synthetic agreement for testing.", "No real parties or data.")
	final, err := seal.Seal(context.Background(), original, seal.Options{
		Signer:  pki.Seal.Key,
		Chain:   []*x509.Certificate{pki.Seal.Cert},
		TSAURL:  srv.URL,
		At:      now,
		Fields:  []seal.Field{{Page: 1, X: 1000, Y: 2000, Width: 2400, Height: 700, Drawing: [][][]int{{{30, 50}, {450, 190}}}}},
		Summary: []string{"Signing summary", "Request req_x (synthetic). Signer One <signer1@example.com> signed. Ação çé (Latin-1) and ✓ (unsupported).", "/ByteRange[0 ********** ********** **********]"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.HasPrefix(final, original) {
		t.Fatal("final PDF does not start with the original bytes")
	}

	rdr, err := pdf.NewReader(bytes.NewReader(final), int64(len(final)))
	if err != nil || rdr.NumPage() != 2 {
		t.Fatalf("want 2 pages, err=%v", err)
	}
	contents := rdr.Page(1).V.Key("Contents")
	if contents.Len() != 3 || contents.Index(2).Kind() != pdf.Stream || !bytes.Contains(final, []byte("30 50 m 30 50 l 450 190 l S")) {
		t.Fatal("mark missing from the first page")
	}
	assertPAdESBT(t, final)
	if externalValidators(t) {
		path := filepath.Join(t.TempDir(), "check.pdf")
		if werr := os.WriteFile(path, final, 0o600); werr != nil {
			t.Fatal(werr)
		}
		if out, qerr := exec.Command("qpdf", "--check", path).CombinedOutput(); qerr != nil {
			t.Fatalf("qpdf: %v\n%s", qerr, out)
		}
	}

	verifyFinal(t, final, pki)

	if externalValidators(t) {
		path := filepath.Join(t.TempDir(), "final.pdf")
		if werr := os.WriteFile(path, final, 0o600); werr != nil {
			t.Fatal(werr)
		}
		out, perr := exec.Command("pdfsig", "-nocert", path).CombinedOutput()
		if perr != nil || !strings.Contains(string(out), "Signature is Valid") {
			t.Fatalf("pdfsig: %v\n%s", perr, out)
		}
		t.Logf("pdfsig:\n%s", out)
	}
}

func assertPAdESBT(t *testing.T, final []byte) {
	t.Helper()
	if bytes.Contains(final, []byte("adbe.pkcs7.detached")) || bytes.Count(final, []byte("/SubFilter /ETSI.CAdES.detached")) != 1 {
		t.Fatal("want exactly one /SubFilter /ETSI.CAdES.detached")
	}
	m := regexp.MustCompile(`/ByteRange ?\[(\d+) +(\d+) +(\d+) +(\d+) *\]`).FindSubmatch(final)
	var br [4]int
	for i := range br {
		br[i], _ = strconv.Atoi(string(m[i+1]))
	}
	if br[0] != 0 || br[2]+br[3] != len(final) {
		t.Fatalf("byte range %v does not cover the whole file", br)
	}
	hole := final[br[1]:br[2]]
	padded, err := hex.DecodeString(string(hole[1 : len(hole)-1]))
	if err != nil {
		t.Fatal(err)
	}
	var cms asn1.RawValue
	rest, err := asn1.Unmarshal(padded, &cms)
	if err != nil {
		t.Fatal(err)
	}
	if len(bytes.Trim(rest, "\x00")) != 0 {
		t.Fatal("signature padding is not zero")
	}
	der := cms.FullBytes
	p7, err := pkcs7.Parse(der)
	if err != nil {
		t.Fatal(err)
	}
	si := p7.Signers[0]
	var got []string
	for _, a := range si.AuthenticatedAttributes {
		got = append(got, a.Type.String())
	}
	slices.Sort(got)
	want := []string{"1.2.840.113549.1.9.16.2.47", "1.2.840.113549.1.9.3", "1.2.840.113549.1.9.4"}
	if !slices.Equal(got, want) {
		t.Fatalf("signed attributes %v, want %v", got, want)
	}
	if len(si.UnauthenticatedAttributes) != 1 || !si.UnauthenticatedAttributes[0].Type.Equal(asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 16, 2, 14}) {
		t.Fatalf("want only signature-time-stamp unsigned attribute, got %v", si.UnauthenticatedAttributes)
	}
	if !bytes.Contains(final, []byte("/M (D:")) {
		t.Fatal("signature dictionary lacks /M")
	}
}

func externalValidators(t *testing.T) bool {
	t.Helper()
	if os.Getenv("INKLESS_EXTERNAL_VALIDATORS") != "1" {
		return false
	}
	for _, tool := range []string{"qpdf", "pdfsig"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Logf("%s not installed", tool)
			return false
		}
	}
	return true
}

func verifyFinal(t *testing.T, final []byte, pki *devpki.Set) {
	t.Helper()
	roots := x509.NewCertPool()
	roots.AddCert(pki.SealRoot.Cert)
	roots.AddCert(pki.TSARoot.Cert)
	opts := verify.DefaultVerifyOptions() //nolint:staticcheck // the fluent replacement needs golang.org/x/image in go.mod
	opts.TrustedRoots = roots
	opts.SkipRevocationCheck = true
	resp, err := verify.VerifyWithOptions(bytes.NewReader(final), int64(len(final)), opts) //nolint:staticcheck // see above
	if err != nil {
		t.Fatal(err)
	}
	if len(resp.Signers) != 1 {
		t.Fatalf("want 1 signature, got %d", len(resp.Signers))
	}
	s := resp.Signers[0]
	if !s.ValidSignature || !s.TrustedIssuer {
		t.Fatalf("signature valid=%v trusted=%v errors=%v", s.ValidSignature, s.TrustedIssuer, s.ValidationErrors)
	}
	if s.TimestampStatus != "valid" || !s.TimestampTrusted {
		t.Fatalf("timestamp status=%q trusted=%v warnings=%v", s.TimestampStatus, s.TimestampTrusted, s.Warnings)
	}
}

func TestTimestampPasswordStaysOutOfErrors(t *testing.T) {
	pki, err := devpki.New(time.Now())
	if err != nil {
		t.Fatal(err)
	}
	var user, password string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		user, password, _ = r.BasicAuth()
		http.Error(w, strings.Repeat("unavailable ", 1000), http.StatusServiceUnavailable)
	}))
	defer srv.Close()
	login := "tsa-user:tsa-secret"
	try := func() error {
		_, sealErr := seal.Seal(context.Background(), fixture.SyntheticPDF("Synthetic"), seal.Options{
			Signer: pki.Seal.Key, Chain: []*x509.Certificate{pki.Seal.Cert}, At: time.Now(),
			TSAURL: strings.Replace(srv.URL, "://", "://"+login+"@", 1),
		})
		return sealErr
	}
	if err = try(); err == nil || user != "tsa-user" || password != "tsa-secret" {
		t.Fatalf("the authority got %q %q, err = %.500v", user, password, err)
	}
	if msg := err.Error(); !strings.Contains(msg, "503") || strings.Contains(msg, "unavailable") {
		t.Fatalf("want the status without the response body: %.500s", msg)
	}
	srv.Close()
	for _, login = range []string{login, ":tsa-secret"} {
		if err = try(); err == nil || strings.Contains(err.Error(), "tsa-secret") {
			t.Fatalf("%s: err = %v", login, err)
		}
	}
}

// TestSealRepeated seals with fresh keys many times so that signature and
// timestamp sizes vary, including DER ending in zero bytes.
func TestSealRepeated(t *testing.T) {
	original := fixture.SyntheticPDF("Synthetic agreement for testing.")
	var tsa http.Handler
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { tsa.ServeHTTP(w, r) }))
	defer srv.Close()
	for i := range 200 {
		now := time.Now()
		pki, err := devpki.New(now)
		if err != nil {
			t.Fatal(err)
		}
		tsa = devpki.TSAHandler(pki.TSA, time.Now)
		final, err := seal.Seal(context.Background(), original, seal.Options{
			Signer: pki.Seal.Key, Chain: []*x509.Certificate{pki.Seal.Cert}, TSAURL: srv.URL, At: now,
			Summary: []string{"Signing summary", "Synthetic line " + strconv.Itoa(i)},
		})
		if err != nil {
			t.Fatal(err)
		}
		assertPAdESBT(t, final)
		verifyFinal(t, final, pki)
	}
}

func TestSummaryPaginates(t *testing.T) {
	pki, err := devpki.New(time.Now())
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(devpki.TSAHandler(pki.TSA, time.Now))
	defer srv.Close()
	lines := []string{"Signing summary"}
	for i := range 150 {
		lines = append(lines, "Signer "+strconv.Itoa(i)+" "+strings.Repeat("synthetic detail ", 12))
	}
	original := fixture.SyntheticPDF("Synthetic agreement for testing.")
	final, err := seal.Seal(context.Background(), original, seal.Options{
		Signer: pki.Seal.Key, Chain: []*x509.Certificate{pki.Seal.Cert}, TSAURL: srv.URL, At: time.Now(), Summary: lines,
	})
	if err != nil {
		t.Fatal(err)
	}
	rdr, err := pdf.NewReader(bytes.NewReader(final), int64(len(final)))
	if err != nil {
		t.Fatal(err)
	}
	if rdr.NumPage() < 4 {
		t.Fatalf("want the summary on several pages, got %d pages in total", rdr.NumPage())
	}
	var text strings.Builder
	for i := 2; i <= rdr.NumPage(); i++ {
		for _, tx := range rdr.Page(i).Content().Text {
			text.WriteString(tx.S)
		}
	}
	if !strings.Contains(text.String(), "149") {
		t.Fatalf("last line missing from the summary (%d pages, tail %q)", rdr.NumPage(), text.String()[max(0, text.Len()-80):])
	}
	if strings.Contains(text.String(), "...") {
		t.Fatal("summary was truncated")
	}
	assertPAdESBT(t, final)
	verifyFinal(t, final, pki)
}

func TestSignaturePageRotation(t *testing.T) {
	pki, err := devpki.New(time.Now())
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(devpki.TSAHandler(pki.TSA, time.Now))
	defer srv.Close()
	const resources = "/Resources << /Font << /F1 4 0 R >> >>"
	field := seal.Field{Page: 1, X: 0, Y: 0, Width: 2000, Height: 500, Drawing: [][][]int{{{0, 0}, {720, 216}}}}
	for degrees, matrix := range map[int]string{
		0:   "1 0 0 -1 5.000000 610.000000",
		90:  "0 1 1 0 5.000000 10.000000",
		180: "-1 0 0 1 405.000000 10.000000",
		270: "0 -1 -1 0 405.000000 610.000000",
		45:  "",
	} {
		box := "/Rotate " + strconv.Itoa(degrees) + " /CropBox[5 10 405 610]"
		original := bytes.Replace(fixture.SyntheticPDF(), []byte(resources), []byte(box+strings.Repeat(" ", len(resources)-len(box))), 1)
		if matrix == "" {
			if seal.Check(t.Context(), original, field) == nil {
				t.Fatal("accepted invalid rotation")
			}
			continue
		}
		final, sealErr := seal.Seal(t.Context(), original, seal.Options{Signer: pki.Seal.Key, Chain: []*x509.Certificate{pki.Seal.Cert}, TSAURL: srv.URL, At: time.Now(), Fields: []seal.Field{field}})
		if sealErr != nil || !bytes.Contains(final, []byte(matrix+" cm")) {
			t.Fatalf("incorrect transform at %d degrees: %v", degrees, sealErr)
		}
	}
}
