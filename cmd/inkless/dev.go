package main

import (
	"cmp"
	"context"
	_ "embed"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/edgar4/inkless/client"
	"github.com/edgar4/inkless/evidence"
	"github.com/edgar4/inkless/internal/service"
	"github.com/edgar4/inkless/storage"
)

//go:embed sample.pdf
var samplePDF []byte

const devDir = ".inkless"

type devMode struct {
	origins []string
	webhook string
	out     io.Writer
}

func runDev(args []string, stdout, stderr io.Writer) error {
	flags := newFlagSet("dev", stderr)
	var origins multi
	flags.Var(&origins, "origin", "")
	webhook := flags.String("webhook-url", "", "")
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 {
		return errUsage
	}
	if len(origins) == 0 {
		origins = multi{"http://localhost:3000"}
	}
	return runServe(stderr, &devMode{origins: origins, webhook: *webhook, out: stdout})
}

func (d *devMode) prepare(c *config) error {
	if !c.dev() {
		return errors.New("inkless dev is for development only: unset INKLESS_SIGNING_KEY and use a local INKLESS_PUBLIC_URL, or run inkless serve")
	}
	if err := os.MkdirAll(filepath.Join(devDir, "blobs"), 0o700); err != nil {
		return fmt.Errorf("create %s: %w", devDir, err)
	}
	if err := writePrivate(filepath.Join(devDir, ".gitignore"), "*\n"); err != nil {
		return err
	}
	if c.db == "" {
		c.db = "sqlite:" + filepath.Join(devDir, "dev.db")
	}
	if c.blobs == "" {
		c.blobs = "file:" + filepath.Join(devDir, "blobs")
	}
	return nil
}

func (d *devMode) start(ctx context.Context, c *config, s *service.Service) error {
	envFile := client.DevEnvFile
	app, err := d.app(ctx, s)
	if err != nil {
		return err
	}
	key, err := fileKey(envFile)
	if err != nil {
		return err
	}
	id, err := s.Authenticate(ctx, key)
	var se *service.Error
	if errors.As(err, &se) && se.Status == 401 || err == nil && id != app {
		creds, rerr := s.RotateAPIKey(ctx, app)
		if rerr != nil {
			return fmt.Errorf("dev app key: %w", rerr)
		}
		key, err = creds.APIKey, nil
	}
	if err != nil {
		return fmt.Errorf("dev app key: %w", err)
	}
	secret, err := s.WebhookSecret(ctx, app)
	if err != nil {
		return fmt.Errorf("dev app webhook secret: %w", err)
	}
	env := fmt.Sprintf("INKLESS_API_URL=%s\nINKLESS_APP_ID=%s\nINKLESS_API_KEY=%s\nINKLESS_WEBHOOK_SECRET=%s\n", c.public, app, key, secret)
	if werr := writePrivate(envFile, env); werr != nil {
		return werr
	}
	link, err := sampleLink(ctx, s, app)
	if err != nil {
		return fmt.Errorf("sample request: %w", err)
	}
	emit(d.out, `
Inkless is running in development mode at %s (synthetic keys: never use it for real documents).

Sign the sample document now:
  %s
The code it asks for appears in this terminal, or in Mailpit if you set INKLESS_SMTP_URL.

Your app's settings (also in %s):
  %s
Signers can return to: %s
Webhooks go to: %s
Next: https://edgar4.github.io/inkless/quickstart/

`, c.public, link, envFile, strings.ReplaceAll(strings.TrimSpace(env), "\n", "\n  "), strings.Join(d.origins, ", "), cmp.Or(d.webhook, "(none; set -webhook-url)"))
	return nil
}

func (d *devMode) app(ctx context.Context, s *service.Service) (string, error) {
	id, err := s.Setting(ctx, "dev_app")
	if err == nil {
		err = s.UpdateApplication(ctx, id, func(a *service.ApplicationSettings) { a.AllowedOrigins, a.WebhookURL = d.origins, d.webhook })
		if err == nil {
			return id, nil
		}
	}
	if !errors.Is(err, storage.ErrNotFound) {
		return "", fmt.Errorf("dev app: %w", err)
	}
	creds, err := s.CreateApplication(ctx, &service.ApplicationSettings{Name: "Dev app", AllowedOrigins: d.origins, WebhookURL: d.webhook})
	if err != nil {
		return "", fmt.Errorf("dev app: %w", err)
	}
	if err = s.PutSetting(ctx, "dev_app", creds.ApplicationID); err != nil {
		return "", fmt.Errorf("dev app: %w", err)
	}
	return creds.ApplicationID, nil
}

func sampleLink(ctx context.Context, s *service.Service, app string) (string, error) {
	doc, err := s.CreateDocument(ctx, app, samplePDF, nil, evidence.SHA256Hex(samplePDF))
	if err != nil {
		return "", err
	}
	in := client.CreateSigningRequest{
		DocumentID: doc.ID, InviteByEmail: true, ExternalRef: "sample",
		Signers: []client.SignerInput{{Ref: "tenant", Name: "Daniel Okafor", Email: "daniel@example.test"}},
	}
	if err = in.SetSignatureFields([]client.SignatureField{{Signer: "tenant", Page: 2, X: 5270, Y: 700, Width: 3000, Height: 640}}); err != nil {
		return "", fmt.Errorf("signature fields: %w", err)
	}
	r, err := s.CreateRequest(ctx, app, &in)
	if err != nil {
		return "", err
	}
	if _, err = s.Issue(ctx, app, r.ID); err != nil {
		return "", err
	}
	return s.InviteLink(r.ID, "tenant"), nil
}

func fileKey(path string) (string, error) {
	b, err := os.ReadFile(path) //nolint:gosec // G304: the dev env file this command writes
	if errors.Is(err, fs.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("read %s: %w", path, err)
	}
	for line := range strings.SplitSeq(string(b), "\n") {
		if v, ok := strings.CutPrefix(line, "INKLESS_API_KEY="); ok {
			return v, nil
		}
	}
	return "", nil
}

func writePrivate(path, data string) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".tmp-*")
	if err != nil {
		return fmt.Errorf("write %s: %w", path, err)
	}
	_, err = f.WriteString(data)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(f.Name(), path)
	}
	if err != nil {
		_ = os.Remove(f.Name())
		return fmt.Errorf("write %s: %w", path, err)
	}
	return nil
}
