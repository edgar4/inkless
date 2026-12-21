package main

import (
	"context"
	"net"
	"os"
	"testing"
	"time"

	"github.com/edgar4/inkless/client"
	"github.com/edgar4/inkless/internal/service"
	"github.com/edgar4/inkless/internal/testenv"
)

func TestClient(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	dbURL, drop, err := testenv.Database(ctx, "sqlite")
	if err != nil {
		t.Fatal(err)
	}
	defer drop()
	env, err := testenv.Start(ctx, dbURL)
	if err != nil {
		t.Fatal(err)
	}
	defer env.Close()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	origin := "http://" + ln.Addr().String()
	creds, err := env.Service.CreateApplication(ctx, &service.ApplicationSettings{Name: "Synthetic", AllowedOrigins: []string{origin}})
	if err != nil {
		t.Fatal(err)
	}
	pdf, err := os.ReadFile("../../cmd/inkless/sample.pdf")
	if err != nil {
		t.Fatal(err)
	}
	t.Chdir(t.TempDir())
	signed := make(chan error, 1)
	link := func(u string) {
		go func() {
			b := testenv.NewBrowser(env.URL)
			if _, serr := b.Ready(u, env.Mailer, "sam@example.test"); serr != nil {
				signed <- serr
				return
			}
			_, serr := b.Sign()
			signed <- serr
		}()
	}
	if err = run(ctx, client.New(env.URL, creds.APIKey), ln, origin, pdf, link); err != nil {
		t.Fatal(err)
	}
	if err = <-signed; err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{"final.pdf", "evidence.zip"} {
		if info, serr := os.Stat(f); serr != nil || info.Size() == 0 {
			t.Fatalf("%s: %v", f, serr)
		}
	}
}
