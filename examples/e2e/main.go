// Command e2e runs a complete signing flow against an in-process Inkless:
// two synthetic signers sign in sequence through the hosted pages, webhooks
// are received and verified, and the artifacts pass verification.
//
// INKLESS_TEST_SIGNING_KEY seals and signs evidence with a key provider URL
// (for example an OpenBao Transit key) instead of a development key;
// INKLESS_TEST_SMTP_URL and INKLESS_TEST_MAILPIT_URL send the codes through
// Mailpit.
package main

import (
	"context"
	"crypto"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/edgar4/inkless/client"
	"github.com/edgar4/inkless/internal/devpki"
	"github.com/edgar4/inkless/internal/fixture"
	"github.com/edgar4/inkless/internal/mail"
	"github.com/edgar4/inkless/internal/service"
	"github.com/edgar4/inkless/internal/signer"
	_ "github.com/edgar4/inkless/internal/signer/transit" // registers the transit key providers
	"github.com/edgar4/inkless/internal/testenv"
	"github.com/edgar4/inkless/verify"
)

const returnURL = "https://app.example.test/after-signing"

func main() {
	out := flag.String("out", "", "directory to write final.pdf, evidence.zip and the trust anchors to")
	flag.Parse()
	if err := run(context.Background(), "sqlite", *out, log.Printf); err != nil {
		log.Fatal(err)
	}
}

type receiver struct {
	secrets []string
	mu      sync.Mutex
	events  []client.Event
	errs    []error
}

func (rc *receiver) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	ev, err := client.VerifyWebhook(rc.secrets, r.Header, body, time.Now())
	rc.mu.Lock()
	defer rc.mu.Unlock()
	if err != nil {
		rc.errs = append(rc.errs, err)
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	rc.events = append(rc.events, *ev)
	w.WriteHeader(http.StatusNoContent)
}

func (rc *receiver) snapshot() ([]client.Event, []error) {
	rc.mu.Lock()
	defer rc.mu.Unlock()
	return append([]client.Event(nil), rc.events...), append([]error(nil), rc.errs...)
}

func run(ctx context.Context, driver, out string, logf func(string, ...any)) error {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	dbURL, dropDB, err := testenv.Database(ctx, driver)
	if err != nil {
		return err
	}
	defer dropDB()
	var sealKey crypto.Signer
	if raw := os.Getenv("INKLESS_TEST_SIGNING_KEY"); raw != "" {
		if sealKey, err = signer.OpenKey(ctx, raw); err != nil {
			return fmt.Errorf("INKLESS_TEST_SIGNING_KEY: %w", err)
		}
		logf("seal and evidence key from %s", strings.SplitN(raw, ":", 2)[0])
	}
	pki, err := devpki.NewWithSealKey(time.Now(), sealKey)
	if err != nil {
		return fmt.Errorf("dev pki: %w", err)
	}
	keys, err := signer.DevKeys(pki, time.Now().UTC())
	if err != nil {
		return fmt.Errorf("dev keys: %w", err)
	}
	env, err := testenv.StartWith(ctx, dbURL, keys, pki.TSA)
	if err != nil {
		return err
	}
	defer env.Close()
	if api := os.Getenv("INKLESS_TEST_MAILPIT_URL"); api != "" {
		relay, perr := mail.ParseSMTP(os.Getenv("INKLESS_TEST_SMTP_URL"), "inkless@example.test")
		if perr != nil {
			return fmt.Errorf("INKLESS_TEST_SMTP_URL: %w", perr)
		}
		env.Mailer.UseMailpit(relay, api)
		logf("mail goes through Mailpit at %s", api)
	}
	run := strconv.FormatInt(time.Now().UnixNano(), 36)

	rc := &receiver{}
	hooks := httptest.NewServer(rc)
	defer hooks.Close()
	creds, err := env.Service.CreateApplication(ctx, &service.ApplicationSettings{
		Name: "Example Lettings (synthetic)", BrandColor: "#2d6a4f",
		WebhookURL: hooks.URL, AllowedOrigins: []string{"https://app.example.test"},
	})
	if err != nil {
		return err
	}
	rc.secrets = []string{creds.WebhookSecret}
	c := &client.Client{BaseURL: env.URL, APIKey: creds.APIKey}
	logf("application %s", creds.ApplicationID)

	pdf := fixture.SyntheticPDF("Synthetic tenancy agreement", "Landlord: Alex Example", "Tenant: Sam Sample", "Rent: 1 000 EUR per month")
	doc, err := c.UploadDocument(ctx, pdf, client.IdempotencyKey())
	if err != nil {
		return err
	}
	signers := []client.SignerInput{
		{Ref: "landlord", Name: "Alex Example", Email: "alex+" + run + "@example.test", Order: 1},
		{Ref: "tenant", Name: "Sam Sample", Email: "sam+" + run + "@example.test", Order: 2},
	}
	draft := client.CreateSigningRequest{
		DocumentID: doc.ID, Signers: signers, Routing: "sequential",
		ExpiresAt: time.Now().Add(7 * 24 * time.Hour), ExternalRef: "lease-synthetic-1",
	}
	if fieldsErr := draft.SetSignatureFields([]client.SignatureField{
		{Signer: "landlord", Page: 1, X: 1200, Y: 3000, Width: 2800, Height: 650},
		{Signer: "tenant", Page: 1, X: 5700, Y: 3000, Width: 2800, Height: 650},
	}); fieldsErr != nil {
		return fieldsErr
	}
	req, err := c.CreateSigningRequest(ctx, draft, client.IdempotencyKey())
	if err != nil {
		return err
	}
	if req, err = c.Issue(ctx, req.ID, client.IdempotencyKey()); err != nil {
		return err
	}
	logf("request %s issued", req.ID)

	for _, sg := range signers {
		sess, sessErr := c.CreateSession(ctx, req.ID, sg.Ref, client.CreateSession{
			Assertion: client.Assertion{Subject: "user-" + sg.Ref, Email: sg.Email, Method: "password", AuthenticatedAt: time.Now().Add(-time.Minute)},
			ReturnURL: returnURL,
		}, client.IdempotencyKey())
		if sessErr != nil {
			return fmt.Errorf("session for %s: %w", sg.Ref, sessErr)
		}
		b := testenv.NewBrowser(env.URL)
		r, readyErr := b.Ready(sess.URL, env.Mailer, sg.Email)
		if readyErr != nil {
			return readyErr
		}
		if r.Status != http.StatusOK || !strings.Contains(r.Body, `action="/c/sign"`) {
			return fmt.Errorf("%s: review page not reached (status %d)", sg.Ref, r.Status)
		}
		if r, readyErr = b.Sign(); readyErr != nil {
			return readyErr
		}
		if r.Status != http.StatusSeeOther || !strings.HasPrefix(r.Location, returnURL+"?") {
			return fmt.Errorf("%s: sign returned %d %q", sg.Ref, r.Status, r.Location)
		}
		logf("%s signed, redirected to %s", sg.Ref, r.Location)
	}

	for {
		if req, err = c.GetSigningRequest(ctx, req.ID); err != nil {
			return err
		}
		if req.State == client.StateCompleted && req.ArtifactsReady {
			break
		}
		if waitErr := sleep(ctx); waitErr != nil {
			return fmt.Errorf("waiting for artifacts: state %s: %w", req.State, waitErr)
		}
	}
	final, err := c.Artifact(ctx, req.ID, "final.pdf")
	if err != nil {
		return err
	}
	pkg, err := c.Artifact(ctx, req.ID, "evidence.zip")
	if err != nil {
		return err
	}
	for name, rep := range map[string]*verify.Report{"evidence.zip": verify.Package(pkg, env.VerifyOptions()), "final.pdf": verify.PDF(final, env.VerifyOptions())} {
		if rep.Failed() || (name == "evidence.zip" && rep.Result != verify.Passed) {
			var sb strings.Builder
			_ = rep.WriteText(&sb)
			return fmt.Errorf("%s did not verify:\n%s", name, sb.String())
		}
	}
	logf("artifacts verified")
	if out != "" {
		if err := write(out, pki, final, pkg); err != nil {
			return err
		}
	}

	var events []client.Event
	for {
		var errs []error
		events, errs = rc.snapshot()
		if len(errs) > 0 {
			return errors.Join(errs...)
		}
		if n := len(events); n > 0 && events[n-1].Type == client.EventRequestCompleted {
			break
		}
		if waitErr := sleep(ctx); waitErr != nil {
			return fmt.Errorf("waiting for webhooks (%d received): %w", len(events), waitErr)
		}
	}
	for i := range events {
		if ev := &events[i]; ev.Sequence != int64(i+1) || ev.RequestID != req.ID {
			return fmt.Errorf("webhook %d: sequence %d for %s", i, ev.Sequence, ev.RequestID)
		}
	}
	if !events[len(events)-1].Request.ArtifactsReady {
		return errors.New("request.completed arrived before artifacts were ready")
	}
	logf("%d webhooks received in order", len(events))
	return nil
}

func write(dir string, pki *devpki.Set, final, pkg []byte) error {
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return fmt.Errorf("create output directory: %w", err)
	}
	for name, b := range map[string][]byte{"final.pdf": final, "evidence.zip": pkg, "seal-ca.pem": signer.CertPEM(pki.SealRoot.Cert), "tsa-ca.pem": signer.CertPEM(pki.TSARoot.Cert)} {
		if err := os.WriteFile(filepath.Join(dir, name), b, 0o600); err != nil {
			return fmt.Errorf("write %s: %w", name, err)
		}
	}
	return nil
}

func sleep(ctx context.Context) error {
	select {
	case <-ctx.Done():
		return fmt.Errorf("wait: %w", ctx.Err())
	case <-time.After(50 * time.Millisecond):
		return nil
	}
}
