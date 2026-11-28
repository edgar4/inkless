package service

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/mail"
	"sort"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/edgar4/inkless/client"
	"github.com/edgar4/inkless/evidence"
	"github.com/edgar4/inkless/internal/pdf"
)

// CreateDocument stores an immutable PDF after checking its digest and limits.
func (s *Service) CreateDocument(ctx context.Context, app string, b []byte, expectedSHA256 string) (*client.Document, error) {
	sum := evidence.SHA256Hex(b)
	if exp := strings.ToLower(strings.TrimSpace(expectedSHA256)); exp != sum {
		if _, err := hex.DecodeString(exp); err != nil || len(exp) != 64 {
			return nil, errf(400, "invalid_request", "X-Expected-SHA256 must be 64 hex characters")
		}
		return nil, errf(422, "document_digest_mismatch", "the uploaded bytes do not match X-Expected-SHA256")
	}
	pages, err := pdf.Inspect(b, s.cfg.PDFLimits)
	if err != nil {
		code := map[error]string{
			pdf.ErrTooLarge: "pdf_too_large", pdf.ErrEncrypted: "pdf_encrypted", pdf.ErrTooManyPages: "pdf_too_many_pages",
			pdf.ErrSigned: "pdf_signed", pdf.ErrUnsealable: "pdf_unsupported",
		}[err]
		if code == "" {
			code = "pdf_malformed"
		}
		status := 422
		if err == pdf.ErrTooLarge {
			status = 413
		}
		return nil, errf(status, code, "%v", err)
	}
	d := &client.Document{ID: newID("doc"), SHA256: sum, Size: int64(len(b)), Pages: pages}
	_, err = s.db.Exec(ctx, `INSERT INTO documents (id, application_id, sha256, size, pages, content) VALUES ($1,$2,$3,$4,$5,$6)`,
		d.ID, app, d.SHA256, d.Size, d.Pages, b)
	return d, err
}

// CreateRequest stores a draft signing request.
func (s *Service) CreateRequest(ctx context.Context, app string, in client.CreateSigningRequest) (*client.SigningRequest, error) {
	now := s.now()
	bad := func(f string, a ...any) error { return errf(422, "invalid_request", f, a...) }
	if in.Routing != "parallel" && in.Routing != "sequential" {
		return nil, bad("routing must be parallel or sequential")
	}
	if in.Assurance == "" {
		in.Assurance = AssuranceCode
	}
	if in.Assurance != AssuranceCode {
		return nil, bad("assurance must be %q", AssuranceCode)
	}
	if in.ConsentVersion == "" {
		in.ConsentVersion = CurrentConsent
	}
	if in.Locale == "" {
		in.Locale = "en"
	}
	if _, ok := consentTexts[in.ConsentVersion][in.Locale]; !ok {
		return nil, bad("unknown consent_version %q or locale %q", in.ConsentVersion, in.Locale)
	}
	if !in.ExpiresAt.After(now) || in.ExpiresAt.After(now.AddDate(1, 0, 0)) {
		return nil, bad("expires_at must be in the future and within one year")
	}
	if len(in.ExternalRef) > 256 {
		return nil, bad("external_ref is longer than 256 characters")
	}
	if len(in.Metadata) == 0 {
		in.Metadata = json.RawMessage("{}")
	}
	var meta map[string]any
	if len(in.Metadata) > 8192 || json.Unmarshal(in.Metadata, &meta) != nil || meta == nil {
		return nil, bad("metadata must be a JSON object of at most 8 KiB")
	}
	if len(in.Signers) == 0 || len(in.Signers) > MaxSigners {
		return nil, bad("between 1 and %d signers are required", MaxSigners)
	}
	refs, orders := map[string]bool{}, map[int]bool{}
	for i := range in.Signers {
		sg := &in.Signers[i]
		if sg.Order == 0 {
			sg.Order = i + 1
		}
		addr, err := mail.ParseAddress(sg.Email)
		switch {
		case sg.Ref == "" || len(sg.Ref) > 128 || refs[sg.Ref]:
			return nil, bad("signer refs must be unique, 1-128 characters")
		case sg.Name == "" || len(sg.Name) > 200:
			return nil, bad("signer %q: name must be 1-200 characters", sg.Ref)
		case err != nil || addr.Address != sg.Email:
			return nil, bad("signer %q: email must be a plain address", sg.Ref)
		case in.Routing == "sequential" && orders[sg.Order]:
			return nil, bad("sequential signers need distinct order values")
		case sg.Order < 1:
			return nil, bad("signer order must be positive")
		}
		refs[sg.Ref], orders[sg.Order] = true, true
	}

	id := newID("req")
	err := s.tx(ctx, func(tx pgx.Tx) error {
		var ok bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM documents WHERE id=$1 AND application_id=$2)`, in.DocumentID, app).Scan(&ok); err != nil {
			return err
		}
		if !ok {
			return errf(422, "invalid_request", "document_id not found")
		}
		if _, err := tx.Exec(ctx, `INSERT INTO signing_requests (id, application_id, document_id, state, routing, assurance, consent_version, locale,
			expires_at, external_ref, metadata, created_at, updated_at) VALUES ($1,$2,$3,'draft',$4,$5,$6,$7,$8,$9,$10,$11,$11)`,
			id, app, in.DocumentID, in.Routing, in.Assurance, in.ConsentVersion, in.Locale, in.ExpiresAt, in.ExternalRef, in.Metadata, now); err != nil {
			return err
		}
		for _, sg := range in.Signers {
			if _, err := tx.Exec(ctx, `INSERT INTO signers (request_id, ref, name, email, ord, state) VALUES ($1,$2,$3,$4,$5,'waiting')`,
				id, sg.Ref, sg.Name, sg.Email, sg.Order); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return s.GetRequest(ctx, app, id)
}

// Issue freezes a draft and makes the first signers ready.
func (s *Service) Issue(ctx context.Context, app, id string) (*client.SigningRequest, error) {
	err := s.withRequest(ctx, app, id, func(t *rtx) error {
		if t.r.State != client.StateDraft {
			return errf(409, "invalid_state", "only a draft can be issued")
		}
		if !t.now.Before(t.r.ExpiresAt) {
			return errExpired
		}
		t.r.State, t.r.IssuedAt = client.StateIssued, &t.now
		if err := t.event(client.EventRequestIssued, "", map[string]string{"document_sha256": t.r.Document.SHA256, "consent_version": t.r.ConsentVersion}); err != nil {
			return err
		}
		return t.readyNext()
	})
	if err != nil {
		return nil, err
	}
	return s.GetRequest(ctx, app, id)
}

// Revoke ends an open request.
func (s *Service) Revoke(ctx context.Context, app, id, reason string) (*client.SigningRequest, error) {
	if reason == "" || len(reason) > 1000 {
		return nil, errf(422, "invalid_request", "reason must be 1-1000 characters")
	}
	err := s.withRequest(ctx, app, id, func(t *rtx) error {
		if !t.open() {
			return errf(409, "invalid_state", "only an issued or partially signed request can be revoked")
		}
		t.r.RevokeReason = reason
		return t.end(client.StateRevoked, client.EventRequestRevoked, map[string]string{"reason": reason})
	})
	if err != nil {
		return nil, err
	}
	return s.GetRequest(ctx, app, id)
}

func (s *Service) GetRequest(ctx context.Context, app, id string) (*client.SigningRequest, error) {
	return loadView(ctx, s.db, app, id)
}

const pageSize = 100

// ListRequests returns requests updated at or after since, ordered by
// (updated_at, id), with an opaque cursor.
func (s *Service) ListRequests(ctx context.Context, app string, since time.Time, cursor string) (*client.SigningRequestList, error) {
	afterT, afterID := since, ""
	if cursor != "" {
		raw, err := base64.RawURLEncoding.DecodeString(cursor)
		t, id, ok := strings.Cut(string(raw), "|")
		pt, perr := time.Parse(time.RFC3339Nano, t)
		if err != nil || !ok || perr != nil {
			return nil, errf(400, "invalid_request", "invalid cursor")
		}
		afterT, afterID = pt, id
	}
	rows, err := s.db.Query(ctx, `SELECT id FROM signing_requests WHERE application_id=$1 AND (updated_at, id) > ($2, $3)
		ORDER BY updated_at, id LIMIT $4`, app, afterT, afterID, pageSize+1)
	if err != nil {
		return nil, err
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return nil, err
	}
	out := &client.SigningRequestList{Data: []client.SigningRequest{}}
	for i, id := range ids {
		if i == pageSize {
			last := out.Data[pageSize-1]
			out.NextCursor = base64.RawURLEncoding.EncodeToString([]byte(last.UpdatedAt.Format(time.RFC3339Nano) + "|" + last.ID))
			break
		}
		v, err := loadView(ctx, s.db, app, id)
		if err != nil {
			return nil, err
		}
		out.Data = append(out.Data, *v)
	}
	return out, nil
}

// Artifact returns final.pdf or evidence.zip of a completed request.
func (s *Service) Artifact(ctx context.Context, app, id, name string) ([]byte, error) {
	col := map[string]string{"final.pdf": "final_pdf", "evidence.zip": "evidence"}[name]
	if col == "" {
		return nil, errNotFound
	}
	var state string
	if err := s.db.QueryRow(ctx, `SELECT state FROM signing_requests WHERE id=$1 AND application_id=$2`, id, app).Scan(&state); err != nil {
		return nil, err
	}
	if state != client.StateCompleted {
		return nil, errf(409, "invalid_state", "artifacts exist only for completed requests")
	}
	var b []byte
	err := s.db.QueryRow(ctx, `SELECT `+col+` FROM artifacts WHERE request_id=$1`, id).Scan(&b)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, errf(409, "artifacts_not_ready", "artifacts are being produced; retry shortly")
	}
	return b, err
}

type querier interface {
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
}

// loadView reads a request snapshot. app may be empty for internal use.
func loadView(ctx context.Context, q querier, app, id string) (*client.SigningRequest, error) {
	var v client.SigningRequest
	err := q.QueryRow(ctx, `SELECT r.id, r.state, r.sequence, r.external_ref, r.metadata, r.routing, r.assurance, r.consent_version,
		r.locale, r.expires_at, r.revoke_reason, r.created_at, r.updated_at, r.issued_at, r.ended_at,
		d.id, d.sha256, d.size, d.pages, EXISTS (SELECT 1 FROM artifacts a WHERE a.request_id = r.id)
		FROM signing_requests r JOIN documents d ON d.id = r.document_id
		WHERE r.id = $1 AND ($2 = '' OR r.application_id = $2)`, id, app).Scan(
		&v.ID, &v.State, &v.Sequence, &v.ExternalRef, &v.Metadata, &v.Routing, &v.Assurance, &v.ConsentVersion,
		&v.Locale, &v.ExpiresAt, &v.RevokeReason, &v.CreatedAt, &v.UpdatedAt, &v.IssuedAt, &v.EndedAt,
		&v.Document.ID, &v.Document.SHA256, &v.Document.Size, &v.Document.Pages, &v.ArtifactsReady)
	if err != nil {
		return nil, err
	}
	rows, err := q.Query(ctx, `SELECT ref, name, email, ord, state, signed_at, declined_at, decline_reason FROM signers WHERE request_id=$1 ORDER BY ord, ref`, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var sg client.Signer
		if err := rows.Scan(&sg.Ref, &sg.Name, &sg.Email, &sg.Order, &sg.State, &sg.SignedAt, &sg.DeclinedAt, &sg.DeclineReason); err != nil {
			return nil, err
		}
		v.Signers = append(v.Signers, sg)
	}
	return &v, rows.Err()
}

// rtx is a transaction holding the request row lock. Changes are written
// by event and finish.
type rtx struct {
	pgx.Tx
	ctx      context.Context
	s        *Service
	r        *client.SigningRequest
	app      string
	hook     string
	lastHash string
	now      time.Time
	events   []evidence.Event
	ids      []string
}

// withRequest locks the request row (scoped to app unless app is empty),
// runs fn and writes the request, events and webhook deliveries.
func (s *Service) withRequest(ctx context.Context, app, id string, fn func(*rtx) error) error {
	return s.tx(ctx, func(tx pgx.Tx) error {
		t, err := s.lock(ctx, tx, app, id)
		if err != nil {
			return err
		}
		if err := fn(t); err != nil {
			return err
		}
		return t.finish()
	})
}

func (s *Service) lock(ctx context.Context, tx pgx.Tx, app, id string) (*rtx, error) {
	t := &rtx{Tx: tx, ctx: ctx, s: s, now: s.now()}
	err := tx.QueryRow(ctx, `SELECT r.application_id, r.last_hash, a.webhook_url FROM signing_requests r JOIN applications a ON a.id = r.application_id
		WHERE r.id=$1 AND ($2 = '' OR r.application_id=$2) FOR UPDATE OF r`, id, app).Scan(&t.app, &t.lastHash, &t.hook)
	if err != nil {
		return nil, err
	}
	if t.r, err = loadView(ctx, tx, "", id); err != nil {
		return nil, err
	}
	return t, nil
}

func (t *rtx) open() bool {
	return t.r.State == client.StateIssued || t.r.State == client.StatePartiallySigned
}

func (t *rtx) signer(ref string) *client.Signer {
	for i := range t.r.Signers {
		if t.r.Signers[i].Ref == ref {
			return &t.r.Signers[i]
		}
	}
	return nil
}

func (t *rtx) event(typ, signer string, data any) error {
	var raw json.RawMessage
	if data != nil {
		b, err := json.Marshal(data)
		if err != nil {
			return err
		}
		raw = b
	}
	t.events = append(t.events, evidence.Event{Type: typ, At: t.now, Signer: signer, Data: raw})
	t.ids = append(t.ids, newID("evt"))
	return nil
}

// readyNext makes waiting signers ready: all of them for parallel routing,
// the lowest order for sequential routing once no earlier signer is pending.
func (t *rtx) readyNext() error {
	waiting := []*client.Signer{}
	for i := range t.r.Signers {
		sg := &t.r.Signers[i]
		switch sg.State {
		case client.SignerReady, client.SignerViewed:
			if t.r.Routing == "sequential" {
				return nil
			}
		case client.SignerWaiting:
			waiting = append(waiting, sg)
		}
	}
	sort.SliceStable(waiting, func(i, j int) bool { return waiting[i].Order < waiting[j].Order })
	if t.r.Routing == "sequential" && len(waiting) > 1 {
		waiting = waiting[:1]
	}
	for _, sg := range waiting {
		sg.State = client.SignerReady
		if err := t.event(client.EventSignerReady, sg.Ref, nil); err != nil {
			return err
		}
	}
	return nil
}

// end moves the request to a terminal state and voids pending signers.
func (t *rtx) end(state, eventType string, data any) error {
	t.r.State, t.r.EndedAt = state, &t.now
	for i := range t.r.Signers {
		if sg := &t.r.Signers[i]; sg.State != client.SignerSigned && sg.State != client.SignerDeclined {
			sg.State = client.SignerVoided
		}
	}
	return t.event(eventType, "", data)
}

func (t *rtx) finish() error {
	ctx, r := t.ctx, t.r
	prev := t.lastHash
	if prev == "" {
		prev = evidence.GenesisPrevHash
	}
	for i := range t.events {
		e := &t.events[i]
		e.Seq, e.PrevHash = r.Sequence+1, prev
		raw, err := json.Marshal(e)
		if err != nil {
			return err
		}
		if e.Hash, err = evidence.EventHash(raw); err != nil {
			return err
		}
		if raw, err = json.Marshal(e); err != nil {
			return err
		}
		if _, err := t.Exec(ctx, `INSERT INTO events (id, request_id, seq, type, at, raw) VALUES ($1,$2,$3,$4,$5,$6)`,
			t.ids[i], r.ID, e.Seq, e.Type, e.At, raw); err != nil {
			return err
		}
		r.Sequence, prev = e.Seq, e.Hash
	}
	if len(t.events) > 0 {
		r.UpdatedAt = t.now
	}
	if _, err := t.Exec(ctx, `UPDATE signing_requests SET state=$2, sequence=$3, last_hash=$4, revoke_reason=$5, updated_at=$6, issued_at=$7, ended_at=$8 WHERE id=$1`,
		r.ID, r.State, r.Sequence, prevOr(prev, t.lastHash), r.RevokeReason, r.UpdatedAt, r.IssuedAt, r.EndedAt); err != nil {
		return err
	}
	for _, sg := range r.Signers {
		if _, err := t.Exec(ctx, `UPDATE signers SET state=$3, signed_at=$4, declined_at=$5, decline_reason=$6 WHERE request_id=$1 AND ref=$2`,
			r.ID, sg.Ref, sg.State, sg.SignedAt, sg.DeclinedAt, sg.DeclineReason); err != nil {
			return err
		}
	}
	if t.hook == "" {
		return nil
	}
	for i, e := range t.events {
		snap := *r
		snap.ArtifactsReady = e.Type == client.EventRequestCompleted
		payload, err := json.Marshal(client.Event{ID: t.ids[i], Type: e.Type, CreatedAt: e.At, RequestID: r.ID, ExternalRef: r.ExternalRef, Sequence: e.Seq, Request: snap})
		if err != nil {
			return err
		}
		if _, err := t.Exec(ctx, `INSERT INTO webhook_deliveries (event_id, application_id, request_id, type, payload, next_attempt_at, created_at)
			VALUES ($1,$2,$3,$4,$5,$6,$6)`, t.ids[i], t.app, r.ID, e.Type, payload, t.now); err != nil {
			return err
		}
	}
	return nil
}

func prevOr(prev, last string) string {
	if prev == evidence.GenesisPrevHash {
		return last
	}
	return prev
}
