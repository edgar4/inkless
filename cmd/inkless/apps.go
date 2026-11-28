package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/edgar4/inkless/internal/service"
)

func printJSON(w io.Writer, v any) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

func runApps(sub string, args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("apps "+sub, flag.ContinueOnError)
	fs.SetOutput(stderr)
	name := fs.String("name", "", "")
	color := fs.String("color", "", "")
	webhook := fs.String("webhook-url", "", "")
	overlap := fs.Duration("overlap", 24*time.Hour, "")
	var origins multi
	fs.Var(&origins, "origin", "")
	if err := fs.Parse(args); err != nil {
		return errUsage
	}
	set := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { set[f.Name] = true })
	ctx := context.Background()
	st, err := openStore(ctx)
	if err != nil {
		return err
	}
	defer st.Close()
	s := service.New(st, service.Config{})
	id := fs.Arg(0)
	if sub != "create" && sub != "list" && (fs.NArg() != 1 || id == "") {
		return fmt.Errorf("apps %s needs one application id", sub)
	}
	switch sub {
	case "create":
		c, err := s.CreateApplication(ctx, service.ApplicationSettings{Name: *name, BrandColor: *color, WebhookURL: *webhook, AllowedOrigins: origins})
		if err != nil {
			return err
		}
		return printJSON(stdout, c)
	case "list":
		apps, err := s.Applications(ctx)
		if err != nil {
			return err
		}
		for _, a := range apps {
			fmt.Fprintf(stdout, "%s\t%s\t%s\t%s\n", a.ID, a.Name, a.WebhookURL, strings.Join(a.AllowedOrigins, ","))
		}
		return nil
	case "update":
		return s.UpdateApplication(ctx, id, func(a *service.ApplicationSettings) {
			if set["name"] {
				a.Name = *name
			}
			if set["color"] {
				a.BrandColor = *color
			}
			if set["webhook-url"] {
				a.WebhookURL = *webhook
			}
			if set["origin"] {
				a.AllowedOrigins = origins
			}
		})
	case "rotate-key":
		c, err := s.RotateAPIKey(ctx, id)
		if err != nil {
			return err
		}
		return printJSON(stdout, c)
	case "rotate-secret":
		c, err := s.RotateWebhookSecret(ctx, id, *overlap)
		if err != nil {
			return err
		}
		return printJSON(stdout, c)
	}
	return errUsage
}
