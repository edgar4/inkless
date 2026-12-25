// Package sqlstore implements storage.Store on database/sql. A driver
// supplies a Dialect: its schema migrations and the few behaviors that
// differ between databases. The SQL it issues is portable across SQLite,
// PostgreSQL and MySQL; times are stored as Unix microseconds.
package sqlstore

import (
	"context"
	"database/sql"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/edgar4/inkless/storage"
)

//go:embed migrations/*.sql
var migrations embed.FS

// Dialect describes a database.
type Dialect struct {
	// Migrations holds *.sql files applied in name order, each once.
	// Statements are separated by ";" at the end of a line. Nil selects the
	// built-in schema, which SQLite and PostgreSQL share.
	Migrations fs.FS
	// Numbered selects numbered placeholders ($1, $2, ...) instead of "?".
	Numbered bool
	// InsertIgnore turns an INSERT into one that skips rows violating a
	// unique constraint. If nil, the plain INSERT runs and an error for
	// which Duplicate is true counts as a skipped row; the database must
	// then roll back only the failed statement, not the transaction.
	InsertIgnore func(insert string) string
	// Duplicate reports a unique-key violation. It is used only when
	// InsertIgnore is nil.
	Duplicate func(error) bool
	// Conflict reports errors that mean a concurrent change won: unique
	// violations, deadlocks, serialization failures, busy databases.
	Conflict func(error) bool
	// Lock, if set, serializes migrations across instances on conn. The
	// returned unlock function releases the lock.
	Lock func(ctx context.Context, conn *sql.Conn) (unlock func(), err error)
}

// IgnoreSuffix is InsertIgnore for databases with ON CONFLICT DO NOTHING.
func IgnoreSuffix(insert string) string { return insert + " ON CONFLICT DO NOTHING" }

// Store is a storage.Store backed by a database/sql database.
type Store struct {
	db *sql.DB
	d  Dialect
}

// New migrates db and returns a store on it.
func New(ctx context.Context, db *sql.DB, d Dialect) (*Store, error) {
	if d.Migrations == nil {
		d.Migrations, _ = fs.Sub(migrations, "migrations")
	}
	s := &Store{db: db, d: d}
	if err := s.migrate(ctx); err != nil {
		return nil, fmt.Errorf("migrate: %w", err)
	}
	return s, nil
}

// Close closes the underlying database.
func (s *Store) Close() error {
	if err := s.db.Close(); err != nil {
		return fmt.Errorf("close database: %w", err)
	}
	return nil
}

// DB returns the underlying database, for tests and tools.
func (s *Store) DB() *sql.DB { return s.db }

func (s *Store) migrate(ctx context.Context) error {
	conn, err := s.db.Conn(ctx)
	if err != nil {
		return fmt.Errorf("acquire connection: %w", err)
	}
	defer func() { _ = conn.Close() }()
	if s.d.Lock != nil {
		unlock, lockErr := s.d.Lock(ctx, conn)
		if lockErr != nil {
			return lockErr
		}
		defer unlock()
	}
	if _, err = conn.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS inkless_migrations (name VARCHAR(255) PRIMARY KEY, applied_at BIGINT NOT NULL)`); err != nil {
		return fmt.Errorf("create migrations table: %w", err)
	}
	names, err := fs.Glob(s.d.Migrations, "*.sql")
	if err != nil {
		return fmt.Errorf("list migrations: %w", err)
	}
	sort.Strings(names)
	for _, name := range names {
		if err = s.applyMigration(ctx, conn, name); err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
	}
	return nil
}

func (s *Store) applyMigration(ctx context.Context, conn *sql.Conn, name string) error {
	var n int
	if err := conn.QueryRowContext(ctx, s.q(`SELECT COUNT(*) FROM inkless_migrations WHERE name = ?`), name).Scan(&n); err != nil {
		return fmt.Errorf("check applied: %w", err)
	}
	if n > 0 {
		return nil
	}
	b, err := fs.ReadFile(s.d.Migrations, name)
	if err != nil {
		return fmt.Errorf("read: %w", err)
	}
	// MySQL commits implicitly at each DDL statement, so there a migration
	// file stays atomic only if it holds a single DDL statement.
	tx, err := conn.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	for _, stmt := range strings.Split(string(b), ";\n") {
		if strings.TrimSpace(stmt) == "" {
			continue
		}
		if _, err = tx.ExecContext(ctx, stmt); err != nil {
			return fmt.Errorf("execute: %w", err)
		}
	}
	if _, err = tx.ExecContext(ctx, s.q(`INSERT INTO inkless_migrations (name, applied_at) VALUES (?, ?)`), name, time.Now().UnixMicro()); err != nil {
		return fmt.Errorf("record: %w", err)
	}
	if err = tx.Commit(); err != nil {
		return fmt.Errorf("commit: %w", err)
	}
	return nil
}

func (s *Store) q(query string) string {
	if !s.d.Numbered {
		return query
	}
	var b strings.Builder
	n := 0
	for _, r := range query {
		if r == '?' {
			n++
			b.WriteString("$" + strconv.Itoa(n))
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

// Tx runs fn in one transaction. It rolls back when fn returns an error or
// panics, and maps serialization failures, deadlocks and unique violations
// to storage.ErrConflict, on commit as well.
func (s *Store) Tx(ctx context.Context, fn func(storage.Tx) error) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin: %w", s.mapErr(err))
	}
	committed := false
	defer func() {
		if !committed {
			_ = tx.Rollback()
		}
	}()
	if err = fn(&txn{s: s, tx: tx}); err != nil {
		return s.mapErr(err)
	}
	if err = tx.Commit(); err != nil {
		return fmt.Errorf("commit: %w", s.mapErr(err))
	}
	committed = true
	return nil
}

func (s *Store) mapErr(err error) error {
	if err == nil || errors.Is(err, storage.ErrConflict) || errors.Is(err, storage.ErrNotFound) {
		return err
	}
	if s.d.Conflict != nil && s.d.Conflict(err) {
		return fmt.Errorf("%w: %w", storage.ErrConflict, err)
	}
	return err
}

type txn struct {
	s  *Store
	tx *sql.Tx
}

func (t *txn) exec(ctx context.Context, query string, args ...any) (int64, error) {
	res, err := t.tx.ExecContext(ctx, t.s.q(query), args...)
	if err != nil {
		return 0, fmt.Errorf("exec: %w", t.s.mapErr(err))
	}
	n, err := res.RowsAffected()
	if err != nil {
		return 0, fmt.Errorf("rows affected: %w", err)
	}
	return n, nil
}

func (t *txn) insertIgnore(ctx context.Context, query string, args ...any) (int64, error) {
	if t.s.d.InsertIgnore != nil {
		return t.exec(ctx, t.s.d.InsertIgnore(query), args...)
	}
	n, err := t.exec(ctx, query, args...)
	if t.s.d.Duplicate(err) {
		return 0, nil
	}
	return n, err
}

func (t *txn) row(ctx context.Context, query string, args ...any) *sql.Row {
	return t.tx.QueryRowContext(ctx, t.s.q(query), args...)
}

func queryAll[T any](ctx context.Context, t *txn, scan func(*sql.Rows) (T, error), query string, args ...any) ([]T, error) {
	rows, err := t.tx.QueryContext(ctx, t.s.q(query), args...)
	if err != nil {
		return nil, fmt.Errorf("query: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []T
	for rows.Next() {
		v, scanErr := scan(rows)
		if scanErr != nil {
			return nil, scanErr
		}
		out = append(out, v)
	}
	if err = rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate rows: %w", err)
	}
	return out, nil
}

func (t *txn) strings(ctx context.Context, query string, args ...any) ([]string, error) {
	return queryAll(ctx, t, func(r *sql.Rows) (string, error) {
		var v string
		if err := r.Scan(&v); err != nil {
			return "", fmt.Errorf("scan: %w", err)
		}
		return v, nil
	}, query, args...)
}

func found(err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, sql.ErrNoRows):
		return storage.ErrNotFound
	}
	return fmt.Errorf("query row: %w", err)
}

func one(n int64, err error) error {
	if err == nil && n != 1 {
		return storage.ErrConflict
	}
	return err
}

func us(t time.Time) int64 { return t.UnixMicro() }

func ut(v int64) time.Time { return time.UnixMicro(v).UTC() }

func nus(t *time.Time) sql.NullInt64 {
	if t == nil {
		return sql.NullInt64{}
	}
	return sql.NullInt64{Int64: t.UnixMicro(), Valid: true}
}

func nut(v sql.NullInt64) *time.Time {
	if !v.Valid {
		return nil
	}
	t := ut(v.Int64)
	return &t
}

type scanner interface{ Scan(...any) error }

func encodeOrigins(origins []string) (string, error) {
	b, err := json.Marshal(append([]string{}, origins...))
	if err != nil {
		return "", fmt.Errorf("encode allowed origins: %w", err)
	}
	return string(b), nil
}

//nolint:gocritic // hugeParam: signature fixed by storage.Tx
func (t *txn) InsertApplication(ctx context.Context, a storage.Application) error {
	origins, err := encodeOrigins(a.AllowedOrigins)
	if err != nil {
		return err
	}
	_, err = t.exec(ctx, `INSERT INTO applications (id, name, brand_color, theme, webhook_url, allowed_origins, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)`,
		a.ID, a.Name, a.BrandColor, nullText(a.Theme), a.WebhookURL, origins, us(a.CreatedAt))
	return err
}

func nullText(b []byte) any {
	if len(b) == 0 {
		return nil
	}
	return string(b)
}

const appCols = `id, name, brand_color, theme, webhook_url, allowed_origins, created_at`

func scanApp(r scanner) (*storage.Application, error) {
	var a storage.Application
	var origins string
	var theme sql.NullString
	var created int64
	if err := r.Scan(&a.ID, &a.Name, &a.BrandColor, &theme, &a.WebhookURL, &origins, &created); err != nil {
		return nil, found(err)
	}
	if theme.String != "" {
		a.Theme = []byte(theme.String)
	}
	a.CreatedAt = ut(created)
	if err := json.Unmarshal([]byte(origins), &a.AllowedOrigins); err != nil {
		return nil, fmt.Errorf("decode allowed origins: %w", err)
	}
	return &a, nil
}

func (t *txn) Application(ctx context.Context, id string) (*storage.Application, error) {
	return scanApp(t.row(ctx, `SELECT `+appCols+` FROM applications WHERE id = ?`, id))
}

func (t *txn) Applications(ctx context.Context) ([]storage.Application, error) {
	return queryAll(ctx, t, func(r *sql.Rows) (storage.Application, error) {
		a, err := scanApp(r)
		if err != nil {
			return storage.Application{}, err
		}
		return *a, nil
	}, `SELECT `+appCols+` FROM applications ORDER BY created_at, id`)
}

//nolint:gocritic // hugeParam: signature fixed by storage.Tx
func (t *txn) UpdateApplication(ctx context.Context, a storage.Application) error {
	origins, err := encodeOrigins(a.AllowedOrigins)
	if err != nil {
		return err
	}
	n, err := t.exec(ctx, `UPDATE applications SET name = ?, brand_color = ?, theme = ?, webhook_url = ?, allowed_origins = ? WHERE id = ?`,
		a.Name, a.BrandColor, nullText(a.Theme), a.WebhookURL, origins, a.ID)
	if err == nil && n == 0 {
		return storage.ErrNotFound
	}
	return err
}

func (t *txn) InsertAPIKey(ctx context.Context, k storage.APIKey) error {
	_, err := t.exec(ctx, `INSERT INTO api_keys (hash, application_id, created_at) VALUES (?, ?, ?)`, k.Hash, k.ApplicationID, us(k.CreatedAt))
	return err
}

func (t *txn) APIKeyApplication(ctx context.Context, hash []byte) (string, error) {
	var app string
	err := t.row(ctx, `SELECT application_id FROM api_keys WHERE hash = ? AND revoked_at IS NULL`, hash).Scan(&app)
	return app, found(err)
}

func (t *txn) RevokeAPIKeys(ctx context.Context, appID string, at time.Time) error {
	_, err := t.exec(ctx, `UPDATE api_keys SET revoked_at = ? WHERE application_id = ? AND revoked_at IS NULL`, us(at), appID)
	return err
}

func (t *txn) InsertWebhookSecret(ctx context.Context, w storage.WebhookSecret) error {
	_, err := t.exec(ctx, `INSERT INTO webhook_secrets (application_id, secret, created_at, expires_at) VALUES (?, ?, ?, ?)`,
		w.ApplicationID, w.Secret, us(w.CreatedAt), nus(w.ExpiresAt))
	return err
}

func (t *txn) WebhookSecrets(ctx context.Context, appID string, now time.Time) ([]storage.WebhookSecret, error) {
	return queryAll(ctx, t, func(r *sql.Rows) (storage.WebhookSecret, error) {
		w := storage.WebhookSecret{ApplicationID: appID}
		var created int64
		var exp sql.NullInt64
		if err := r.Scan(&w.Secret, &created, &exp); err != nil {
			return w, fmt.Errorf("scan: %w", err)
		}
		w.CreatedAt, w.ExpiresAt = ut(created), nut(exp)
		return w, nil
	}, `SELECT secret, created_at, expires_at FROM webhook_secrets
		WHERE application_id = ? AND (expires_at IS NULL OR expires_at > ?) ORDER BY created_at, secret`, appID, us(now))
}

func (t *txn) ExpireWebhookSecrets(ctx context.Context, appID string, at time.Time) error {
	_, err := t.exec(ctx, `UPDATE webhook_secrets SET expires_at = ? WHERE application_id = ? AND (expires_at IS NULL OR expires_at > ?)`, us(at), appID, us(at))
	return err
}

//nolint:gocritic // hugeParam: signature fixed by storage.Tx
func (t *txn) InsertDocument(ctx context.Context, d storage.Document) error {
	_, err := t.exec(ctx, `INSERT INTO documents (id, application_id, sha256, size, pages, created_at) VALUES (?, ?, ?, ?, ?, ?)`,
		d.ID, d.ApplicationID, d.SHA256, d.Size, d.Pages, us(d.CreatedAt))
	return err
}

func (t *txn) Document(ctx context.Context, id string) (*storage.Document, error) {
	var d storage.Document
	var created int64
	err := t.row(ctx, `SELECT id, application_id, sha256, size, pages, created_at FROM documents WHERE id = ?`, id).
		Scan(&d.ID, &d.ApplicationID, &d.SHA256, &d.Size, &d.Pages, &created)
	if err != nil {
		return nil, found(err)
	}
	d.CreatedAt = ut(created)
	return &d, nil
}

func (t *txn) InsertRequest(ctx context.Context, r *storage.Request) error {
	r.Version = 1
	if _, err := t.exec(ctx, `INSERT INTO signing_requests (id, application_id, document_id, state, routing, assurance, consent_version, locale, invite,
		expires_at, external_ref, metadata, sequence, last_hash, revoke_reason, created_at, updated_at, issued_at, ended_at, version)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		r.ID, r.ApplicationID, r.DocumentID, r.State, r.Routing, r.Assurance, r.ConsentVersion, r.Locale, boolInt(r.Invite),
		us(r.ExpiresAt), r.ExternalRef, r.Metadata, r.Sequence, r.LastHash, r.RevokeReason, us(r.CreatedAt), us(r.UpdatedAt),
		nus(r.IssuedAt), nus(r.EndedAt), r.Version); err != nil {
		return err
	}
	for i := range r.Signers {
		sg := &r.Signers[i]
		if _, err := t.exec(ctx, `INSERT INTO signers (request_id, ref, name, email, ord, state, signed_at, declined_at, decline_reason)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`, r.ID, sg.Ref, sg.Name, sg.Email, sg.Order, sg.State, nus(sg.SignedAt), nus(sg.DeclinedAt), sg.DeclineReason); err != nil {
			return err
		}
	}
	return nil
}

func (t *txn) Request(ctx context.Context, id string) (*storage.Request, error) {
	var r storage.Request
	seen := false
	_, err := queryAll(ctx, t, func(rows *sql.Rows) (struct{}, error) {
		var expires, created, updated, invite, sealed int64
		var issued, ended, signed, declined, order, invited, inviteDue, opens, sends, fails, counted sql.NullInt64
		var ref, name, email, state, reason sql.NullString
		if scanErr := rows.Scan(
			&r.ID, &r.ApplicationID, &r.DocumentID, &r.State, &r.Routing, &r.Assurance, &r.ConsentVersion, &r.Locale, &invite, &expires, &r.ExternalRef,
			&r.Metadata, &r.Sequence, &r.LastHash, &r.RevokeReason, &created, &updated, &issued, &ended, &r.Version, &sealed,
			&r.DocumentSHA256, &r.DocumentSize, &r.DocumentPages,
			&ref, &name, &email, &order, &state, &signed, &declined, &reason, &invited, &inviteDue, &opens, &sends, &fails, &counted); scanErr != nil {
			return struct{}{}, fmt.Errorf("scan: %w", scanErr)
		}
		seen = true
		r.Invite, r.Sealed = invite != 0, sealed != 0
		r.ExpiresAt, r.CreatedAt, r.UpdatedAt, r.IssuedAt, r.EndedAt = ut(expires), ut(created), ut(updated), nut(issued), nut(ended)
		if ref.Valid {
			r.Signers = append(r.Signers, storage.Signer{
				Ref: ref.String, Name: name.String, Email: email.String, Order: int(order.Int64),
				State: state.String, SignedAt: nut(signed), DeclinedAt: nut(declined), DeclineReason: reason.String,
				InvitedAt: nut(invited), InviteDueAt: nut(inviteDue),
				Opens: int(opens.Int64), Sends: int(sends.Int64), Fails: int(fails.Int64), CountedAt: nut(counted),
			})
		}
		return struct{}{}, nil
	}, `SELECT r.id, r.application_id, r.document_id, r.state, r.routing, r.assurance, r.consent_version, r.locale, r.invite, r.expires_at, r.external_ref,
		r.metadata, r.sequence, r.last_hash, r.revoke_reason, r.created_at, r.updated_at, r.issued_at, r.ended_at, r.version, r.sealed,
		d.sha256, d.size, d.pages,
		s.ref, s.name, s.email, s.ord, s.state, s.signed_at, s.declined_at, s.decline_reason, s.invited_at, s.invite_due_at,
		s.opens, s.sends, s.fails, s.counted_at
		FROM signing_requests r JOIN documents d ON d.id = r.document_id LEFT JOIN signers s ON s.request_id = r.id
		WHERE r.id = ? ORDER BY s.ord, s.ref`, id)
	if err != nil {
		return nil, err
	}
	if !seen {
		return nil, storage.ErrNotFound
	}
	return &r, nil
}

func (t *txn) UpdateRequest(ctx context.Context, r *storage.Request) error {
	err := one(t.exec(ctx, `UPDATE signing_requests SET state = ?, sequence = ?, last_hash = ?, revoke_reason = ?, updated_at = ?, issued_at = ?,
		ended_at = ?, version = version + 1 WHERE id = ? AND version = ?`,
		r.State, r.Sequence, r.LastHash, r.RevokeReason, us(r.UpdatedAt), nus(r.IssuedAt), nus(r.EndedAt), r.ID, r.Version))
	if err != nil {
		return err
	}
	r.Version++
	for i := range r.Signers {
		sg := &r.Signers[i]
		if _, err := t.exec(ctx, `UPDATE signers SET state = ?, signed_at = ?, declined_at = ?, decline_reason = ?, opens = ?, sends = ?, fails = ?,
			counted_at = ? WHERE request_id = ? AND ref = ?`,
			sg.State, nus(sg.SignedAt), nus(sg.DeclinedAt), sg.DeclineReason, sg.Opens, sg.Sends, sg.Fails, nus(sg.CountedAt), r.ID, sg.Ref); err != nil {
			return err
		}
	}
	return nil
}

func (t *txn) SetInvite(ctx context.Context, requestID, ref string, invitedAt, dueAt *time.Time) error {
	return one(t.exec(ctx, `UPDATE signers SET invited_at = ?, invite_due_at = ? WHERE request_id = ? AND ref = ?`,
		nus(invitedAt), nus(dueAt), requestID, ref))
}

func (t *txn) DueInvites(ctx context.Context, now time.Time, limit int) ([]storage.SignerRef, error) {
	return queryAll(ctx, t, func(r *sql.Rows) (storage.SignerRef, error) {
		var s storage.SignerRef
		if err := r.Scan(&s.RequestID, &s.Ref); err != nil {
			return s, fmt.Errorf("scan: %w", err)
		}
		return s, nil
	}, `SELECT request_id, ref FROM signers WHERE invite_due_at <= ? ORDER BY invite_due_at LIMIT ?`, us(now), limit)
}

func (t *txn) ClaimInvite(ctx context.Context, requestID, ref string, now, until time.Time) (bool, error) {
	n, err := t.exec(ctx, `UPDATE signers SET invite_due_at = ? WHERE request_id = ? AND ref = ? AND invite_due_at <= ?`,
		us(until), requestID, ref, us(now))
	return n == 1, err
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

func (t *txn) ListRequests(ctx context.Context, appID string, after time.Time, afterID string, limit int) ([]string, error) {
	return t.strings(ctx, `SELECT id FROM signing_requests WHERE application_id = ? AND (updated_at > ? OR (updated_at = ? AND id > ?))
		ORDER BY updated_at, id LIMIT ?`, appID, us(after), us(after), afterID, limit)
}

func (t *txn) OverdueRequests(ctx context.Context, now time.Time, limit int) ([]string, error) {
	return t.strings(ctx, `SELECT id FROM signing_requests WHERE state IN ('issued', 'partially_signed') AND expires_at <= ? ORDER BY expires_at LIMIT ?`, us(now), limit)
}

func (t *txn) UnsealedRequests(ctx context.Context, now time.Time, limit int) ([]string, error) {
	return t.strings(ctx, `SELECT id FROM signing_requests WHERE state = 'completed' AND sealed = 0
		AND (seal_lease IS NULL OR seal_lease <= ?) ORDER BY updated_at LIMIT ?`, us(now), limit)
}

func (t *txn) ClaimSeal(ctx context.Context, id string, now, until time.Time) (bool, error) {
	n, err := t.exec(ctx, `UPDATE signing_requests SET seal_lease = ? WHERE id = ? AND sealed = 0 AND (seal_lease IS NULL OR seal_lease <= ?)`,
		us(until), id, us(now))
	return n == 1, err
}

func (t *txn) InsertEvents(ctx context.Context, events []storage.Event) error {
	for _, e := range events {
		if _, err := t.exec(ctx, `INSERT INTO events (id, request_id, seq, type, at, raw) VALUES (?, ?, ?, ?, ?, ?)`,
			e.ID, e.RequestID, e.Seq, e.Type, us(e.At), e.Raw); err != nil {
			return err
		}
	}
	return nil
}

func (t *txn) Events(ctx context.Context, requestID string) ([]storage.Event, error) {
	return queryAll(ctx, t, func(r *sql.Rows) (storage.Event, error) {
		e := storage.Event{RequestID: requestID}
		var at int64
		if err := r.Scan(&e.ID, &e.Seq, &e.Type, &at, &e.Raw); err != nil {
			return e, fmt.Errorf("scan: %w", err)
		}
		e.At = ut(at)
		return e, nil
	}, `SELECT id, seq, type, at, raw FROM events WHERE request_id = ? ORDER BY seq`, requestID)
}

func (t *txn) InsertDeliveries(ctx context.Context, ds []storage.Delivery) error {
	for i := range ds {
		d := &ds[i]
		if _, err := t.exec(ctx, `INSERT INTO webhook_deliveries (event_id, application_id, request_id, type, seq, payload, attempts,
			next_attempt_at, created_at, delivered_at, failed_at, last_error) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			d.EventID, d.ApplicationID, d.RequestID, d.Type, d.Seq, d.Payload, d.Attempts, us(d.NextAttemptAt), us(d.CreatedAt),
			nus(d.DeliveredAt), nus(d.FailedAt), d.LastError); err != nil {
			return err
		}
	}
	return nil
}

const deliveryCols = `event_id, application_id, request_id, type, seq, payload, attempts, next_attempt_at, created_at, delivered_at, failed_at, last_error`

func (t *txn) deliveries(ctx context.Context, query string, args ...any) ([]storage.Delivery, error) {
	return queryAll(ctx, t, func(r *sql.Rows) (storage.Delivery, error) {
		var d storage.Delivery
		var next, created int64
		var delivered, failed sql.NullInt64
		if err := r.Scan(&d.EventID, &d.ApplicationID, &d.RequestID, &d.Type, &d.Seq, &d.Payload, &d.Attempts, &next, &created,
			&delivered, &failed, &d.LastError); err != nil {
			return d, fmt.Errorf("scan: %w", err)
		}
		d.NextAttemptAt, d.CreatedAt, d.DeliveredAt, d.FailedAt = ut(next), ut(created), nut(delivered), nut(failed)
		return d, nil
	}, query, args...)
}

func (t *txn) DueDeliveries(ctx context.Context, now time.Time, limit int) ([]storage.Delivery, error) {
	return t.deliveries(ctx, `SELECT `+deliveryCols+` FROM webhook_deliveries d
		WHERE delivered_at IS NULL AND failed_at IS NULL AND next_attempt_at <= ?
		AND (type <> 'request.completed' OR EXISTS (SELECT 1 FROM artifacts x WHERE x.request_id = d.request_id))
		AND NOT EXISTS (SELECT 1 FROM webhook_deliveries p WHERE p.request_id = d.request_id AND p.seq < d.seq
			AND p.delivered_at IS NULL AND p.failed_at IS NULL)
		ORDER BY next_attempt_at, event_id LIMIT ?`, us(now), limit)
}

func (t *txn) UpdateDelivery(ctx context.Context, d *storage.Delivery, prevNextAttempt time.Time) error {
	return one(t.exec(ctx, `UPDATE webhook_deliveries SET attempts = ?, next_attempt_at = ?, delivered_at = ?, failed_at = ?, last_error = ?
		WHERE event_id = ? AND next_attempt_at = ? AND delivered_at IS NULL AND failed_at IS NULL`,
		d.Attempts, us(d.NextAttemptAt), nus(d.DeliveredAt), nus(d.FailedAt), d.LastError, d.EventID, us(prevNextAttempt)))
}

func (t *txn) FailedDeliveries(ctx context.Context, appID string, limit int) ([]storage.Delivery, error) {
	return t.deliveries(ctx, `SELECT `+deliveryCols+` FROM webhook_deliveries WHERE application_id = ? AND failed_at IS NOT NULL
		ORDER BY failed_at DESC, event_id LIMIT ?`, appID, limit)
}

func (t *txn) InsertSession(ctx context.Context, s *storage.Session) error {
	s.Version = 1
	_, err := t.exec(ctx, `INSERT INTO sessions (id, token_hash, request_id, signer_ref, assertion, return_url, nonce, created_at, link_expires_at,
		opened_at, browser_hash, ceremony_expires_at, ip, user_agent, code_sends, outcome, outcome_at, version)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		s.ID, s.TokenHash, s.RequestID, s.SignerRef, s.Assertion, s.ReturnURL, s.Nonce, us(s.CreatedAt), us(s.LinkExpiresAt),
		nus(s.OpenedAt), s.BrowserHash, nus(s.CeremonyExpiresAt), s.IP, s.UserAgent, s.CodeSends, s.Outcome, nus(s.OutcomeAt), s.Version)
	return err
}

func (t *txn) session(ctx context.Context, col string, hash []byte) (*storage.Session, error) {
	var s storage.Session
	var created, linkExp int64
	var opened, cerExp, outcomeAt sql.NullInt64
	err := t.row(ctx, `SELECT id, token_hash, request_id, signer_ref, assertion, return_url, nonce, created_at, link_expires_at, opened_at,
		browser_hash, ceremony_expires_at, ip, user_agent, code_sends, outcome, outcome_at, version FROM sessions WHERE `+col+` = ?`, hash).Scan(
		&s.ID, &s.TokenHash, &s.RequestID, &s.SignerRef, &s.Assertion, &s.ReturnURL, &s.Nonce, &created, &linkExp, &opened,
		&s.BrowserHash, &cerExp, &s.IP, &s.UserAgent, &s.CodeSends, &s.Outcome, &outcomeAt, &s.Version)
	if err != nil {
		return nil, found(err)
	}
	s.CreatedAt, s.LinkExpiresAt, s.OpenedAt, s.CeremonyExpiresAt, s.OutcomeAt = ut(created), ut(linkExp), nut(opened), nut(cerExp), nut(outcomeAt)
	return &s, nil
}

func (t *txn) SessionByToken(ctx context.Context, h []byte) (*storage.Session, error) {
	return t.session(ctx, "token_hash", h)
}

func (t *txn) SessionByBrowser(ctx context.Context, h []byte) (*storage.Session, error) {
	if len(h) == 0 {
		return nil, storage.ErrNotFound
	}
	return t.session(ctx, "browser_hash", h)
}

func (t *txn) UpdateSession(ctx context.Context, s *storage.Session) error {
	err := one(t.exec(ctx, `UPDATE sessions SET opened_at = ?, browser_hash = ?, ceremony_expires_at = ?, ip = ?, user_agent = ?, code_sends = ?,
		outcome = ?, outcome_at = ?, version = version + 1 WHERE id = ? AND version = ?`,
		nus(s.OpenedAt), s.BrowserHash, nus(s.CeremonyExpiresAt), s.IP, s.UserAgent, s.CodeSends, s.Outcome, nus(s.OutcomeAt), s.ID, s.Version))
	if err == nil {
		s.Version++
	}
	return err
}

func (t *txn) InsertChallenge(ctx context.Context, c *storage.Challenge) error {
	c.Version = 1
	_, err := t.exec(ctx, `INSERT INTO challenges (id, session_id, code_hash, created_at, expires_at, attempts, passed_at, used_at, version)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`, c.ID, c.SessionID, c.CodeHash, us(c.CreatedAt), us(c.ExpiresAt), c.Attempts, nus(c.PassedAt), nus(c.UsedAt), c.Version)
	return err
}

func (t *txn) LatestChallenge(ctx context.Context, sessionID string) (*storage.Challenge, error) {
	var c storage.Challenge
	var created, expires int64
	var passed, used sql.NullInt64
	err := t.row(ctx, `SELECT id, session_id, code_hash, created_at, expires_at, attempts, passed_at, used_at, version FROM challenges
		WHERE session_id = ? ORDER BY created_at DESC, id DESC LIMIT 1`, sessionID).Scan(
		&c.ID, &c.SessionID, &c.CodeHash, &created, &expires, &c.Attempts, &passed, &used, &c.Version)
	if err != nil {
		return nil, found(err)
	}
	c.CreatedAt, c.ExpiresAt, c.PassedAt, c.UsedAt = ut(created), ut(expires), nut(passed), nut(used)
	return &c, nil
}

func (t *txn) UpdateChallenge(ctx context.Context, c *storage.Challenge) error {
	err := one(t.exec(ctx, `UPDATE challenges SET attempts = ?, passed_at = ?, used_at = ?, version = version + 1 WHERE id = ? AND version = ?`,
		c.Attempts, nus(c.PassedAt), nus(c.UsedAt), c.ID, c.Version))
	if err == nil {
		c.Version++
	}
	return err
}

//nolint:gocritic // hugeParam: signature fixed by storage.Tx
func (t *txn) InsertIdempotency(ctx context.Context, k storage.Idempotency) (bool, error) {
	n, err := t.insertIgnore(ctx, `INSERT INTO idempotency_keys (application_id, idem_key, request_hash, status, response, created_at) VALUES (?, ?, ?, ?, ?, ?)`,
		k.ApplicationID, k.Key, k.RequestHash, k.Status, k.Response, us(k.CreatedAt))
	return n == 1, err
}

func (t *txn) Idempotency(ctx context.Context, appID, key string) (*storage.Idempotency, error) {
	k := storage.Idempotency{ApplicationID: appID, Key: key}
	var created int64
	err := t.row(ctx, `SELECT request_hash, status, response, created_at FROM idempotency_keys WHERE application_id = ? AND idem_key = ?`, appID, key).
		Scan(&k.RequestHash, &k.Status, &k.Response, &created)
	if err != nil {
		return nil, found(err)
	}
	k.CreatedAt = ut(created)
	return &k, nil
}

func (t *txn) CompleteIdempotency(ctx context.Context, appID, key string, status int, response []byte) error {
	_, err := t.exec(ctx, `UPDATE idempotency_keys SET status = ?, response = ? WHERE application_id = ? AND idem_key = ?`, status, response, appID, key)
	return err
}

func (t *txn) DeleteIdempotency(ctx context.Context, appID, key string) error {
	_, err := t.exec(ctx, `DELETE FROM idempotency_keys WHERE application_id = ? AND idem_key = ?`, appID, key)
	return err
}

func (t *txn) ReclaimIdempotency(ctx context.Context, appID, key string, staleBefore, now time.Time) (bool, error) {
	n, err := t.exec(ctx, `UPDATE idempotency_keys SET created_at = ? WHERE application_id = ? AND idem_key = ? AND status = 0 AND created_at < ?`,
		us(now), appID, key, us(staleBefore))
	return n == 1, err
}

func (t *txn) PruneIdempotency(ctx context.Context, before time.Time) error {
	_, err := t.exec(ctx, `DELETE FROM idempotency_keys WHERE created_at < ?`, us(before))
	return err
}

func (t *txn) InsertArtifacts(ctx context.Context, a storage.Artifacts) error {
	if _, err := t.insertIgnore(ctx, `INSERT INTO artifacts (request_id, final_pdf_sha256, evidence_sha256, created_at) VALUES (?, ?, ?, ?)`,
		a.RequestID, a.FinalPDFSHA256, a.EvidenceSHA256, us(a.CreatedAt)); err != nil {
		return err
	}
	_, err := t.exec(ctx, `UPDATE signing_requests SET sealed = 1 WHERE id = ?`, a.RequestID)
	return err
}

func (t *txn) BlobReferenced(ctx context.Context, sha256Hex string) (bool, error) {
	var one int
	err := t.row(ctx, `SELECT 1 FROM documents WHERE sha256 = ?
		UNION ALL SELECT 1 FROM artifacts WHERE final_pdf_sha256 = ?
		UNION ALL SELECT 1 FROM artifacts WHERE evidence_sha256 = ? LIMIT 1`, sha256Hex, sha256Hex, sha256Hex).Scan(&one)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	return err == nil, found(err)
}

func (t *txn) Artifacts(ctx context.Context, requestID string) (*storage.Artifacts, error) {
	a := storage.Artifacts{RequestID: requestID}
	var created int64
	err := t.row(ctx, `SELECT final_pdf_sha256, evidence_sha256, created_at FROM artifacts WHERE request_id = ?`, requestID).
		Scan(&a.FinalPDFSHA256, &a.EvidenceSHA256, &created)
	if err != nil {
		return nil, found(err)
	}
	a.CreatedAt = ut(created)
	return &a, nil
}

func (t *txn) Setting(ctx context.Context, name string) ([]byte, error) {
	var b []byte
	err := t.row(ctx, `SELECT value FROM settings WHERE name = ?`, name).Scan(&b)
	return b, found(err)
}

func (t *txn) InsertSetting(ctx context.Context, name string, value []byte) (bool, error) {
	n, err := t.insertIgnore(ctx, `INSERT INTO settings (name, value) VALUES (?, ?)`, name, value)
	return n == 1, err
}

func (t *txn) PutSetting(ctx context.Context, name string, value []byte) error {
	if _, err := t.exec(ctx, `DELETE FROM settings WHERE name = ?`, name); err != nil {
		return err
	}
	_, err := t.exec(ctx, `INSERT INTO settings (name, value) VALUES (?, ?)`, name, value)
	return err
}
