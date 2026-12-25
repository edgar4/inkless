package service

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/mail"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/edgar4/inkless/client"
	"github.com/edgar4/inkless/evidence"
	"github.com/edgar4/inkless/internal/pdf"
	"github.com/edgar4/inkless/storage"
)

// CreateDocument checks body against expectedSHA256, if given, and stores an
// immutable PDF: parts merged in order, or body itself when parts is nil.
func (s *Service) CreateDocument(ctx context.Context, app string, body []byte, parts [][]byte, expectedSHA256 string) (*client.Document, error) {
	if exp := strings.ToLower(strings.TrimSpace(expectedSHA256)); exp != "" && exp != evidence.SHA256Hex(body) {
		if _, err := hex.DecodeString(exp); err != nil || len(exp) != 64 {
			return nil, errf(400, "invalid_request", "X-Expected-SHA256 must be 64 hex characters")
		}
		return nil, errf(422, "document_digest_mismatch", "the uploaded bytes do not match X-Expected-SHA256")
	}
	if parts == nil {
		parts = [][]byte{body}
	}
	b, pages, err := pdf.Merge(ctx, parts, s.cfg.PDFLimits)
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
			return nil, err
		}
		status, code := 422, "pdf_malformed"
		switch {
		case errors.Is(err, pdf.ErrTooLarge):
			status, code = 413, "pdf_too_large"
		case errors.Is(err, pdf.ErrEncrypted):
			code = "pdf_encrypted"
		case errors.Is(err, pdf.ErrTooManyPages):
			code = "pdf_too_many_pages"
		case errors.Is(err, pdf.ErrSigned):
			code = "pdf_signed"
		case errors.Is(err, pdf.ErrUnsealable):
			code = "pdf_unsupported"
		}
		return nil, errf(status, code, "%v", err)
	}
	d := storage.Document{ID: newID("doc"), ApplicationID: app, SHA256: evidence.SHA256Hex(b), Size: int64(len(b)), Pages: pages, CreatedAt: s.now()}
	if _, err := s.putBlob(ctx, b); err != nil {
		return nil, err
	}
	if err := s.tx(ctx, func(x storage.Tx) error { return x.InsertDocument(ctx, d) }); err != nil {
		return nil, err
	}
	return &client.Document{ID: d.ID, SHA256: d.SHA256, Size: d.Size, Pages: d.Pages}, nil
}

// CreateRequest stores a draft signing request. It fills defaults into in.
func (s *Service) CreateRequest(ctx context.Context, app string, in *client.CreateSigningRequest) (*client.SigningRequest, error) {
	now := s.now()
	bad := func(f string, a ...any) error { return errf(422, "invalid_request", f, a...) }
	if in.Routing == "" {
		in.Routing = "parallel"
	}
	if in.Routing != "parallel" && in.Routing != "sequential" {
		return nil, bad("routing must be parallel or sequential")
	}
	if in.Assurance == "" {
		in.Assurance = AssuranceCode
	}
	if in.InviteByEmail && in.Assurance != AssuranceCode {
		return nil, bad("invite_by_email requires the email_code assurance")
	}
	if in.ExpiresAt.IsZero() {
		in.ExpiresAt = now.Add(DefaultExpiry)
	}
	if in.Assurance != AssuranceCode && in.Assurance != client.AssuranceAppSession {
		return nil, bad("unknown assurance")
	}
	fields := len(in.SignatureFields) > 0
	if in.SignatureFields != nil && !fields {
		return nil, bad("signature_fields needs at least one field; leave it out to place none")
	}
	if in.ConsentVersion == "" {
		in.ConsentVersion = defaultConsent(in.Assurance == client.AssuranceAppSession, fields)
	}
	if (in.Assurance == client.AssuranceAppSession) != (in.ConsentVersion == "v3" || in.ConsentVersion == "v4") {
		return nil, bad("consent v3 and v4 are for app_session, v1 and v2 for email_code")
	}
	if fields && !fieldConsent(in.ConsentVersion) {
		return nil, bad("signature_fields need consent v2 or v4")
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
	var meta map[string]json.RawMessage
	if json.Unmarshal(in.Metadata, &meta) != nil || meta == nil {
		return nil, bad("metadata must be a JSON object of at most 8 KiB")
	}
	if fields {
		var err error
		if meta["signature_fields"], err = json.Marshal(in.SignatureFields); err == nil {
			in.Metadata, err = json.Marshal(meta)
		}
		if err != nil {
			return nil, fmt.Errorf("encode signature fields: %w", err)
		}
	}
	if len(in.Metadata) > 8192 {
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

	r := &storage.Request{
		ID: newID("req"), ApplicationID: app, DocumentID: in.DocumentID, State: client.StateDraft, Routing: in.Routing,
		Assurance: in.Assurance, ConsentVersion: in.ConsentVersion, Locale: in.Locale, Invite: in.InviteByEmail, ExpiresAt: in.ExpiresAt.UTC().Truncate(time.Microsecond),
		ExternalRef: in.ExternalRef, Metadata: in.Metadata, CreatedAt: now, UpdatedAt: now,
	}
	for _, sg := range in.Signers {
		r.Signers = append(r.Signers, storage.Signer{Ref: sg.Ref, Name: sg.Name, Email: sg.Email, Order: sg.Order, State: client.SignerWaiting})
	}
	if err := s.insertRequest(ctx, r, refs); err != nil {
		return nil, err
	}
	return s.GetRequest(ctx, app, r.ID)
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
		issued := map[string]any{"document_sha256": t.r.DocumentSHA256, "consent_version": t.r.ConsentVersion}
		fields, err := signatureFields(t.r.ConsentVersion, t.r.Metadata)
		if err != nil {
			return err
		}
		if len(fields) > 0 {
			issued["signature_fields"] = fields
		}
		if err := t.event(client.EventRequestIssued, "", issued); err != nil {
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
		if !t.now.Before(t.r.ExpiresAt) {
			return errExpired
		}
		t.r.RevokeReason = reason
		return t.end(client.StateRevoked, client.EventRequestRevoked, map[string]string{"reason": reason})
	})
	if err != nil {
		return nil, err
	}
	return s.GetRequest(ctx, app, id)
}

// GetRequest returns the application's signing request id.
func (s *Service) GetRequest(ctx context.Context, app, id string) (*client.SigningRequest, error) {
	var v *client.SigningRequest
	err := s.tx(ctx, func(x storage.Tx) error {
		var err error
		v, err = loadView(ctx, x, app, id)
		return err
	})
	return v, err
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
	var out *client.SigningRequestList
	err := s.tx(ctx, func(x storage.Tx) error {
		out = &client.SigningRequestList{Data: []client.SigningRequest{}}
		ids, err := x.ListRequests(ctx, app, afterT, afterID, pageSize+1)
		if err != nil {
			return err
		}
		for i, id := range ids {
			if i == pageSize {
				last := out.Data[pageSize-1]
				out.NextCursor = base64.RawURLEncoding.EncodeToString([]byte(last.UpdatedAt.Format(time.RFC3339Nano) + "|" + last.ID))
				break
			}
			v, err := loadView(ctx, x, app, id)
			if err != nil {
				return err
			}
			out.Data = append(out.Data, *v)
		}
		return nil
	})
	return out, err
}

// Artifact returns final.pdf or evidence.zip of a completed request.
func (s *Service) Artifact(ctx context.Context, app, id, name string) ([]byte, error) {
	if name != "final.pdf" && name != "evidence.zip" {
		return nil, errNotFound
	}
	var a *storage.Artifacts
	err := s.tx(ctx, func(x storage.Tx) error {
		r, err := request(ctx, x, app, id)
		if err != nil {
			return err
		}
		if r.State != client.StateCompleted {
			return errf(409, "invalid_state", "artifacts exist only for completed requests")
		}
		a, err = x.Artifacts(ctx, id)
		if errors.Is(err, storage.ErrNotFound) {
			return errf(409, "artifacts_not_ready", "artifacts are being produced; retry shortly")
		}
		return err
	})
	if err != nil {
		return nil, err
	}
	if name == "evidence.zip" {
		return s.getBlob(ctx, a.EvidenceSHA256)
	}
	return s.getBlob(ctx, a.FinalPDFSHA256)
}

// request reads a request, scoped to app unless app is empty.
func request(ctx context.Context, x storage.Tx, app, id string) (*storage.Request, error) {
	r, err := x.Request(ctx, id)
	if err == nil && app != "" && r.ApplicationID != app {
		return nil, errNotFound
	}
	return r, err
}

func loadView(ctx context.Context, x storage.Tx, app, id string) (*client.SigningRequest, error) {
	r, err := request(ctx, x, app, id)
	if err != nil {
		return nil, err
	}
	return view(r), nil
}

func view(r *storage.Request) *client.SigningRequest {
	v := &client.SigningRequest{
		ID: r.ID, State: r.State, Sequence: r.Sequence, ExternalRef: r.ExternalRef, Metadata: r.Metadata,
		Routing: r.Routing, Assurance: r.Assurance, ConsentVersion: r.ConsentVersion, Locale: r.Locale, InviteByEmail: r.Invite, ExpiresAt: r.ExpiresAt,
		Document:     client.Document{ID: r.DocumentID, SHA256: r.DocumentSHA256, Size: r.DocumentSize, Pages: r.DocumentPages},
		RevokeReason: r.RevokeReason, ArtifactsReady: r.Sealed, CreatedAt: r.CreatedAt, UpdatedAt: r.UpdatedAt, IssuedAt: r.IssuedAt, EndedAt: r.EndedAt,
	}
	for i := range r.Signers {
		sg := &r.Signers[i]
		v.Signers = append(v.Signers, client.Signer{
			Ref: sg.Ref, Name: sg.Name, Email: sg.Email, Order: sg.Order, State: sg.State,
			SignedAt: sg.SignedAt, DeclinedAt: sg.DeclinedAt, DeclineReason: sg.DeclineReason, InvitedAt: sg.InvitedAt,
		})
	}
	return v
}

// rtx changes one request inside a transaction. Events are hash-chained and
// written by finish together with the request, whose stored version must
// not have changed since it was read.
type rtx struct {
	x      storage.Tx
	ctx    context.Context
	r      *storage.Request
	app    *storage.Application
	now    time.Time
	events []evidence.Event
	ids    []string
	snaps  []storage.Request
}

// withRequest runs fn on request id (scoped to app unless app is empty) and
// writes the result, retrying from a fresh read on conflict.
func (s *Service) withRequest(ctx context.Context, app, id string, fn func(*rtx) error) error {
	return s.tx(ctx, func(x storage.Tx) error {
		t, err := s.load(ctx, x, app, id)
		if err != nil {
			return err
		}
		if err := fn(t); err != nil {
			return err
		}
		return t.finish()
	})
}

func (s *Service) load(ctx context.Context, x storage.Tx, app, id string) (*rtx, error) {
	r, err := request(ctx, x, app, id)
	if err != nil {
		return nil, err
	}
	a, err := x.Application(ctx, r.ApplicationID)
	if err != nil {
		return nil, err
	}
	return &rtx{x: x, ctx: ctx, r: r, app: a, now: s.now()}, nil
}

func (t *rtx) open() bool {
	return t.r.State == client.StateIssued || t.r.State == client.StatePartiallySigned
}

func (t *rtx) signer(ref string) *storage.Signer { return signerOf(t.r, ref, t.now) }

func (t *rtx) event(typ, signer string, data any) error {
	var raw json.RawMessage
	if data != nil {
		b, err := json.Marshal(data)
		if err != nil {
			return fmt.Errorf("encode event data: %w", err)
		}
		raw = b
	}
	t.events = append(t.events, evidence.Event{Type: typ, At: t.now, Signer: signer, Data: raw})
	t.ids = append(t.ids, newID("evt"))
	snap := *t.r
	snap.Signers = slices.Clone(t.r.Signers)
	t.snaps = append(t.snaps, snap)
	return nil
}

// readyNext makes waiting signers ready: all of them for parallel routing,
// the lowest order for sequential routing once no earlier signer is pending.
func (t *rtx) readyNext() error {
	waiting := []*storage.Signer{}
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
		if t.r.Invite {
			if err := t.x.SetInvite(t.ctx, t.r.ID, sg.Ref, sg.InvitedAt, &t.now); err != nil {
				return err
			}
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
	if len(t.events) == 0 {
		return nil
	}
	ctx, r := t.ctx, t.r
	prev := r.LastHash
	if prev == "" {
		prev = evidence.GenesisPrevHash
	}
	stored := make([]storage.Event, len(t.events))
	for i := range t.events {
		e := &t.events[i]
		e.Seq, e.PrevHash = r.Sequence+1, prev
		raw, err := json.Marshal(e)
		if err != nil {
			return fmt.Errorf("encode event: %w", err)
		}
		if e.Hash, err = evidence.EventHash(raw); err != nil {
			return fmt.Errorf("hash event: %w", err)
		}
		if raw, err = json.Marshal(e); err != nil {
			return fmt.Errorf("encode event: %w", err)
		}
		stored[i] = storage.Event{ID: t.ids[i], RequestID: r.ID, Seq: e.Seq, Type: e.Type, At: e.At, Raw: raw}
		r.Sequence, prev = e.Seq, e.Hash
	}
	r.LastHash, r.UpdatedAt = prev, t.now
	if err := t.x.UpdateRequest(ctx, r); err != nil {
		return err
	}
	if err := t.x.InsertEvents(ctx, stored); err != nil {
		return err
	}
	if t.app.WebhookURL == "" {
		return nil
	}
	ds := make([]storage.Delivery, len(stored))
	for i, e := range stored {
		snap := &t.snaps[i]
		snap.Sequence, snap.UpdatedAt, snap.Sealed = e.Seq, t.now, e.Type == client.EventRequestCompleted
		payload, err := json.Marshal(client.Event{ID: e.ID, Type: e.Type, CreatedAt: e.At, RequestID: r.ID, ExternalRef: r.ExternalRef, Sequence: e.Seq, Request: *view(snap)})
		if err != nil {
			return fmt.Errorf("encode webhook payload: %w", err)
		}
		ds[i] = storage.Delivery{
			EventID: e.ID, ApplicationID: r.ApplicationID, RequestID: r.ID, Type: e.Type, Seq: e.Seq, Payload: payload,
			NextAttemptAt: t.now, CreatedAt: t.now,
		}
	}
	return t.x.InsertDeliveries(ctx, ds)
}
