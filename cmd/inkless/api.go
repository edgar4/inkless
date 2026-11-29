package main

import (
	"context"
	"io"
	"os"
	"time"

	"github.com/edgar4/inkless/client"
)

func runAPI(sub string, args []string, stdout, stderr io.Writer) error {
	fs := newFlagSet("api "+sub, stderr)
	var since, cursor, reason, out string
	positional := 0
	switch sub {
	case "get":
		positional = 1
	case "list":
		fs.StringVar(&since, "since", "", "")
		fs.StringVar(&cursor, "cursor", "", "")
	case "artifact":
		fs.StringVar(&out, "out", "", "")
		positional = 2
	case "deliveries":
	case "revoke":
		fs.StringVar(&reason, "reason", "", "")
		positional = 1
	default:
		return errUsage
	}
	if err := parseFlags(fs, args, positional); err != nil {
		return err
	}
	switch {
	case sub == "artifact" && out == "":
		return usageError("-out is required")
	case sub == "revoke" && reason == "":
		return usageError("-reason is required")
	}
	var t time.Time
	if since != "" {
		var err error
		if t, err = time.Parse(time.RFC3339, since); err != nil {
			return usageError("-since: " + err.Error())
		}
	}
	key := os.Getenv("INKLESS_API_KEY")
	if key == "" {
		return usageError("INKLESS_API_KEY is required")
	}
	base := os.Getenv("INKLESS_API_URL")
	if base == "" {
		base = "http://127.0.0.1:8080"
	}
	c := client.New(base, key)
	ctx := context.Background()
	var v any
	var err error
	switch sub {
	case "get":
		v, err = c.GetSigningRequest(ctx, fs.Arg(0))
	case "list":
		v, err = c.ListSigningRequests(ctx, t, cursor)
	case "artifact":
		b, aerr := c.Artifact(ctx, fs.Arg(0), fs.Arg(1))
		if aerr != nil {
			return aerr
		}
		return writeFile(out, b)
	case "deliveries":
		v, err = c.FailedWebhookDeliveries(ctx)
	case "revoke":
		v, err = c.Revoke(ctx, fs.Arg(0), reason, client.IdempotencyKey())
	}
	if err != nil {
		return err
	}
	return printJSON(stdout, v)
}
