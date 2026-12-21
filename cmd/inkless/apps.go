package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/edgar4/inkless/client"
	"github.com/edgar4/inkless/internal/service"
	"github.com/edgar4/inkless/storage"
)

func printJSON(w io.Writer, v any) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		return fmt.Errorf("encode json: %w", err)
	}
	return nil
}

func closeStore(st storage.Store, err error) error {
	if cerr := st.Close(); cerr != nil {
		return errors.Join(err, fmt.Errorf("close store: %w", cerr))
	}
	return err
}

func runApps(sub string, args []string, stdout, stderr io.Writer) (err error) {
	fs := newFlagSet("apps "+sub, stderr)
	var name, color, webhook, background, surface, text, font, logo string
	var radius int
	var poweredBy bool
	var overlap time.Duration
	var origins multi
	positional := 0
	switch sub {
	case "create", "update":
		fs.StringVar(&name, "name", "", "")
		fs.StringVar(&color, "color", "", "")
		fs.StringVar(&background, "background", "", "")
		fs.StringVar(&surface, "surface", "", "")
		fs.StringVar(&text, "text", "", "")
		fs.StringVar(&font, "font", "", "")
		fs.IntVar(&radius, "radius", 0, "")
		fs.StringVar(&logo, "logo", "", "")
		fs.BoolVar(&poweredBy, "powered-by", true, "")
		fs.StringVar(&webhook, "webhook-url", "", "")
		fs.Var(&origins, "origin", "")
		if sub == "update" {
			positional = 1
		}
	case "list":
	case "rotate-key":
		positional = 1
	case "rotate-secret":
		fs.DurationVar(&overlap, "overlap", 24*time.Hour, "")
		positional = 1
	default:
		return errUsage
	}
	if perr := fs.Parse(args); perr != nil || fs.NArg() > positional {
		return errUsage
	}
	set := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { set[f.Name] = true })
	id := fs.Arg(0)
	if positional == 1 && id == "" {
		id = client.Getenv("INKLESS_APP_ID")
	}
	if positional == 1 && id == "" {
		return usageError("apps " + sub + " needs one application id")
	}
	var logoBytes []byte
	if logo != "" {
		if logoBytes, err = os.ReadFile(logo); err != nil { //nolint:gosec // G304: the operator names the logo file
			return fmt.Errorf("read logo: %w", err)
		}
	}
	theme := func(a *service.ApplicationSettings) {
		a.BrandColor = pick(set["color"], color, a.BrandColor)
		t := &a.Theme
		t.Background = pick(set["background"], background, t.Background)
		t.Surface = pick(set["surface"], surface, t.Surface)
		t.Text = pick(set["text"], text, t.Text)
		t.Font = pick(set["font"], font, t.Font)
		if set["radius"] {
			t.Radius = &radius
		}
		if set["logo"] {
			t.Logo = logoBytes
		}
		if set["powered-by"] {
			t.HidePoweredBy = !poweredBy
		}
	}
	ctx := context.Background()
	st, err := openStoreAt(ctx, databaseURL())
	if err != nil {
		return err
	}
	defer func() { err = closeStore(st, err) }()
	s := service.New(st, service.Config{})
	switch sub {
	case "create":
		a := service.ApplicationSettings{Name: name, WebhookURL: webhook, AllowedOrigins: origins}
		theme(&a)
		c, cerr := s.CreateApplication(ctx, &a)
		if cerr != nil {
			return cerr
		}
		return printJSON(stdout, c)
	case "list":
		apps, lerr := s.Applications(ctx)
		if lerr != nil {
			return lerr
		}
		for i := range apps {
			a := &apps[i]
			if _, err = fmt.Fprintf(stdout, "%s\t%s\t%s\t%s\n", a.ID, a.Name, a.WebhookURL, strings.Join(a.AllowedOrigins, ",")); err != nil {
				return fmt.Errorf("write list: %w", err)
			}
		}
		return nil
	case "update":
		return s.UpdateApplication(ctx, id, func(a *service.ApplicationSettings) {
			if set["name"] {
				a.Name = name
			}
			theme(a)
			if set["webhook-url"] {
				a.WebhookURL = webhook
			}
			if set["origin"] {
				a.AllowedOrigins = origins
			}
		})
	case "rotate-key":
		c, rerr := s.RotateAPIKey(ctx, id)
		if rerr != nil {
			return rerr
		}
		return printJSON(stdout, c)
	}
	c, rerr := s.RotateWebhookSecret(ctx, id, overlap)
	if rerr != nil {
		return rerr
	}
	return printJSON(stdout, c)
}

func pick(set bool, v, old string) string {
	if set {
		return v
	}
	return old
}
