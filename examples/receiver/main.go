// Command receiver is a production-shaped webhook receiver. It keeps a
// durable copy of every signing request in SQLite, so a crash, a duplicate
// or an out-of-order delivery never loses or rewinds an update:
//
//   - Each webhook is verified, then saved only if its sequence is newer than
//     the saved one. Duplicates and late arrivals are acknowledged and ignored.
//   - A catch-up loop lists requests updated since the last run, for
//     updates whose webhooks never arrived.
//   - Completed requests have final.pdf and evidence.zip saved once, outside
//     the webhook handler, so slow downloads never delay the 2xx response.
//
// Run `inkless dev -webhook-url http://localhost:3001/webhooks`, then
// `go run ./examples/receiver`.
package main

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"time"

	_ "modernc.org/sqlite"

	"github.com/edgar4/inkless/client"
)

const schema = `
CREATE TABLE IF NOT EXISTS requests (
	id TEXT PRIMARY KEY,
	state TEXT NOT NULL,
	sequence INTEGER NOT NULL,
	updated_at TEXT NOT NULL,
	files_saved INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS cursor (id INTEGER PRIMARY KEY CHECK (id = 1), updated_since TEXT NOT NULL);`

type receiver struct {
	db      *sql.DB
	api     *client.Client
	secrets []string
	files   string
}

func main() {
	secret := client.Getenv("INKLESS_WEBHOOK_SECRET")
	if secret == "" {
		log.Fatal("set INKLESS_WEBHOOK_SECRET or run inkless dev in this folder")
	}
	r, err := open("receiver.db", client.FromEnv(), []string{secret}, "signed")
	if err != nil {
		log.Fatal(err)
	}
	if err = r.serve("localhost:3001"); err != nil {
		log.Fatal(err)
	}
}

func (r *receiver) serve(addr string) error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	go r.loop(ctx, 30*time.Second)
	srv := &http.Server{Addr: addr, Handler: r, ReadHeaderTimeout: 10 * time.Second}
	go func() { <-ctx.Done(); _ = srv.Shutdown(context.WithoutCancel(ctx)) }()
	log.Printf("receiving webhooks on http://%s/webhooks", addr)
	if err := srv.ListenAndServe(); !errors.Is(err, http.ErrServerClosed) {
		return fmt.Errorf("listen: %w", err)
	}
	return nil
}

func open(path string, api *client.Client, secrets []string, files string) (*receiver, error) {
	db, err := sql.Open("sqlite", "file:"+path+"?_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)")
	if err != nil {
		return nil, fmt.Errorf("open %s: %w", path, err)
	}
	if _, err = db.Exec(schema); err != nil {
		return nil, fmt.Errorf("create tables: %w", err)
	}
	return &receiver{db: db, api: api, secrets: secrets, files: files}, nil
}

func (r *receiver) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	if req.Method != http.MethodPost || req.URL.Path != "/webhooks" {
		http.NotFound(w, req)
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, req.Body, 1<<20))
	if err != nil {
		http.Error(w, "body too large", http.StatusRequestEntityTooLarge)
		return
	}
	ev, err := client.VerifyWebhook(r.secrets, req.Header, body, time.Now())
	if err != nil {
		http.Error(w, "invalid signature", http.StatusUnauthorized)
		return
	}
	if err := r.save(req.Context(), &ev.Request); err != nil {
		log.Printf("save %s: %v", ev.RequestID, err) //nolint:gosec // the ID was authenticated by VerifyWebhook
		http.Error(w, "try again", http.StatusServiceUnavailable)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// save stores the request unless the saved copy is as new or newer.
func (r *receiver) save(ctx context.Context, sr *client.SigningRequest) error {
	_, err := r.db.ExecContext(ctx, `
		INSERT INTO requests (id, state, sequence, updated_at) VALUES (?, ?, ?, ?)
		ON CONFLICT (id) DO UPDATE SET state = excluded.state, sequence = excluded.sequence, updated_at = excluded.updated_at
		WHERE excluded.sequence > requests.sequence`,
		sr.ID, sr.State, sr.Sequence, sr.UpdatedAt.UTC().Format(time.RFC3339Nano))
	if err != nil {
		return fmt.Errorf("save request: %w", err)
	}
	return nil
}

func (r *receiver) loop(ctx context.Context, every time.Duration) {
	for {
		if err := r.catchUp(ctx); err != nil {
			log.Printf("catch up: %v", err)
		}
		if err := r.saveFiles(ctx); err != nil {
			log.Printf("save files: %v", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(every):
		}
	}
}

// catchUp saves every request updated since the last run. It starts five
// minutes early because a change can commit late with an earlier time.
func (r *receiver) catchUp(ctx context.Context) error {
	var since time.Time
	var raw string
	switch err := r.db.QueryRowContext(ctx, `SELECT updated_since FROM cursor`).Scan(&raw); {
	case err == nil:
		if since, err = time.Parse(time.RFC3339Nano, raw); err != nil {
			return fmt.Errorf("read cursor: %w", err)
		}
		since = since.Add(-5 * time.Minute)
	case !errors.Is(err, sql.ErrNoRows):
		return fmt.Errorf("read cursor: %w", err)
	}
	latest, cursor := since, ""
	for {
		page, err := r.api.ListSigningRequests(ctx, since, cursor)
		if err != nil {
			return fmt.Errorf("list requests: %w", err)
		}
		for i := range page.Data {
			if err := r.save(ctx, &page.Data[i]); err != nil {
				return err
			}
			if page.Data[i].UpdatedAt.After(latest) {
				latest = page.Data[i].UpdatedAt
			}
		}
		if cursor = page.NextCursor; cursor == "" {
			break
		}
	}
	_, err := r.db.ExecContext(ctx, `INSERT INTO cursor (id, updated_since) VALUES (1, ?)
		ON CONFLICT (id) DO UPDATE SET updated_since = excluded.updated_since`, latest.UTC().Format(time.RFC3339Nano))
	if err != nil {
		return fmt.Errorf("save cursor: %w", err)
	}
	return nil
}

// saveFiles downloads the files of completed requests that don't have them yet.
func (r *receiver) saveFiles(ctx context.Context) error {
	ids, err := r.completed(ctx)
	if err != nil {
		return fmt.Errorf("list completed: %w", err)
	}
	var errs []error
	for _, id := range ids {
		errs = append(errs, r.saveFilesOf(ctx, id))
	}
	return errors.Join(errs...)
}

func (r *receiver) saveFilesOf(ctx context.Context, id string) error {
	dir := filepath.Join(r.files, id)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create %s: %w", dir, err)
	}
	for _, name := range []string{"final.pdf", "evidence.zip"} {
		b, err := r.api.Artifact(ctx, id, name)
		if err != nil {
			return fmt.Errorf("download %s of %s: %w", name, id, err)
		}
		if err = os.WriteFile(filepath.Join(dir, name), b, 0o600); err != nil {
			return fmt.Errorf("write %s: %w", name, err)
		}
	}
	if _, err := r.db.ExecContext(ctx, `UPDATE requests SET files_saved = 1 WHERE id = ?`, id); err != nil {
		return fmt.Errorf("mark %s saved: %w", id, err)
	}
	log.Printf("saved the files of %s in %s", id, dir)
	return nil
}

func (r *receiver) completed(ctx context.Context) ([]string, error) {
	rows, err := r.db.QueryContext(ctx, `SELECT id FROM requests WHERE state = ? AND files_saved = 0`, client.StateCompleted)
	if err != nil {
		return nil, err //nolint:wrapcheck // wrapped by the caller
	}
	defer func() { _ = rows.Close() }()
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err //nolint:wrapcheck // wrapped by the caller
		}
		ids = append(ids, id)
	}
	return ids, rows.Err() //nolint:wrapcheck // wrapped by the caller
}
