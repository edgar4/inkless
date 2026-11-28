package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"strings"
	"time"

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
	var name, color, webhook string
	var overlap time.Duration
	var origins multi
	positional := 0
	switch sub {
	case "create", "update":
		fs.StringVar(&name, "name", "", "")
		fs.StringVar(&color, "color", "", "")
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
	if perr := parseFlags(fs, args, positional); perr != nil {
		return perr
	}
	set := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { set[f.Name] = true })
	id := fs.Arg(0)
	if positional == 1 && id == "" {
		return usageError("apps " + sub + " needs one application id")
	}
	ctx := context.Background()
	st, err := openStore(ctx)
	if err != nil {
		return err
	}
	defer func() { err = closeStore(st, err) }()
	s := service.New(st, service.Config{})
	switch sub {
	case "create":
		c, cerr := s.CreateApplication(ctx, service.ApplicationSettings{Name: name, BrandColor: color, WebhookURL: webhook, AllowedOrigins: origins})
		if cerr != nil {
			return cerr
		}
		return printJSON(stdout, c)
	case "list":
		apps, lerr := s.Applications(ctx)
		if lerr != nil {
			return lerr
		}
		for _, a := range apps {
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
			if set["color"] {
				a.BrandColor = color
			}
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
