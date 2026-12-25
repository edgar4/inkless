// Package httpapi serves the Inkless API v1 (api/openapi.yaml).
package httpapi

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"runtime"
	"strings"
	"time"

	"github.com/edgar4/inkless/client"
	"github.com/edgar4/inkless/evidence"
	"github.com/edgar4/inkless/internal/service"
	"github.com/edgar4/inkless/verify"
)

const (
	jsonLimit     = 64 << 10
	verifyLimit   = 64 << 20
	verifyTimeout = 30 * time.Second
)

type api struct {
	s      *service.Service
	maxPDF int64
	// verifySlots bounds running verifications, including ones whose caller
	// gave up waiting, since verification cannot be canceled.
	verifySlots chan struct{}
}

var errVerifyBusy = &service.Error{Status: 429, Code: "verify_busy", Message: "too many verifications are running; retry later"}

type file struct {
	contentType string
	data        []byte
}

type handler func(r *http.Request, app string, body []byte) (status int, resp any, err error)

// Register adds the API routes to mux.
func Register(mux *http.ServeMux, s *service.Service, maxPDF int64) {
	a := &api{s: s, maxPDF: maxPDF, verifySlots: make(chan struct{}, max(1, runtime.GOMAXPROCS(0)/2))}
	a.route(mux, "POST /v1/documents", maxPDF+1, true, a.createDocument)
	a.route(mux, "POST /v1/signing-requests", jsonLimit, true, a.createRequest)
	a.route(mux, "POST /v1/signing-requests/{id}/issue", jsonLimit, true, a.issue)
	a.route(mux, "POST /v1/signing-requests/{id}/revoke", jsonLimit, true, a.revoke)
	a.route(mux, "POST /v1/signing-requests/{id}/signers/{signer}/sessions", jsonLimit, true, a.createSession)
	a.route(mux, "GET /v1/signing-requests/{id}", 0, false, a.getRequest)
	a.route(mux, "GET /v1/signing-requests", 0, false, a.listRequests)
	a.route(mux, "GET /v1/signing-requests/{id}/artifacts/{name}", 0, false, a.artifact)
	a.route(mux, "GET /v1/webhook-deliveries", 0, false, a.failedDeliveries)
	// Verification is a pure function of its input; the response is not
	// stored, so uploaded files never persist.
	a.route(mux, "POST /v1/verify", verifyLimit, false, a.verify)
	mux.HandleFunc("GET /.well-known/inkless/keys.json", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "public, max-age=300")
		_, _ = w.Write(s.Keys().KeyList)
	})
}

func (a *api) route(mux *http.ServeMux, pattern string, limit int64, store bool, h handler) {
	post := strings.HasPrefix(pattern, "POST ")
	mux.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
		ctx := r.Context()
		key, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		app, err := a.s.Authenticate(ctx, key)
		if !ok || err != nil {
			a.writeErr(w, r, pattern, err)
			return
		}
		var body []byte
		idem := r.Header.Get("Idempotency-Key")
		if post && !store && len(a.verifySlots) == cap(a.verifySlots) {
			// Verification is the only POST that is not stored. Refuse it
			// before buffering its body when no slot is free.
			a.writeErr(w, r, pattern, errVerifyBusy)
			return
		}
		if post {
			if body, err = io.ReadAll(http.MaxBytesReader(w, r.Body, limit)); err != nil {
				a.writeErr(w, r, pattern, bodyErr(err))
				return
			}
		}
		if post && store {
			sum := sha256.New()
			sum.Write([]byte(r.Method + " " + r.URL.Path + "\n" + r.Header.Get("Content-Type") + "\n" + r.Header.Get("X-Expected-Sha256") + "\n"))
			sum.Write(body)
			stored, ierr := a.s.IdempotencyBegin(ctx, app, idem, sum.Sum(nil))
			if ierr != nil {
				a.writeErr(w, r, pattern, ierr)
				return
			}
			if stored != nil {
				w.Header().Set("Idempotent-Replayed", "true")
				writeRaw(w, stored.Status, "application/json", stored.Body)
				return
			}
		}
		status, resp, err := h(r, app, body)
		ct, out := "application/json", []byte(nil)
		if err == nil {
			ct, out, err = encode(resp)
		}
		if err != nil {
			e := a.s.Report(ctx, pattern, err)
			status, ct, out = e.Status, "application/json", errBody(e)
		}
		if post && store {
			if err := a.s.IdempotencyEnd(ctx, app, idem, status, out); err != nil {
				a.writeErr(w, r, pattern, err)
				return
			}
		}
		writeRaw(w, status, ct, out)
	})
}

func bodyErr(err error) error {
	var tooLarge *http.MaxBytesError
	if errors.As(err, &tooLarge) {
		return &service.Error{Status: 413, Code: "body_too_large", Message: "request body too large"}
	}
	return &service.Error{Status: 400, Code: "invalid_request", Message: "request body could not be read"}
}

func encode(resp any) (contentType string, body []byte, err error) {
	if f, ok := resp.(file); ok {
		return f.contentType, f.data, nil
	}
	if body, err = json.Marshal(resp); err != nil {
		return "", nil, fmt.Errorf("encode response: %w", err)
	}
	return "application/json", body, nil
}

var hints = map[string]string{
	"unauthorized":             "Send the app's API key as Authorization: Bearer KEY. inkless dev saves one in .inkless/dev.env.",
	"idempotency_key_required": "Send an Idempotency-Key header: a new random value for each operation, and the same value when you retry it.",
	"idempotency_key_reused":   "This Idempotency-Key was used for a different request. Use a new key for a new operation.",
	"unsupported_media_type":   "Send one PDF with Content-Type: application/pdf, or several as multipart/form-data parts named pdf.",
	"document_digest_mismatch": "Set X-Expected-SHA256 to the hex SHA-256 of the exact bytes you send.",
	"pdf_encrypted":            "Remove the PDF's password and upload it again.",
	"pdf_signed":               "Upload the PDF from before it was signed. Inkless can't add signatures to a signed PDF.",
	"signer_not_ready":         "Check the signer's state. With sequential routing, earlier signers must finish first; a signer who signed or declined can't start again.",
	"assertion_email_mismatch": "Use the signer's email from the request in the assertion.",
	"return_url_not_allowed":   "Use an origin registered for the app. To add one, run inkless apps update with an -origin flag for every origin the app should keep.",
	"artifacts_not_ready":      "Wait for the request.completed webhook, or poll the request until artifacts_ready is true.",
}

func errBody(e *service.Error) []byte {
	b, _ := json.Marshal(map[string]client.Error{"error": {Code: e.Code, Message: e.Message, Hint: hints[e.Code]}})
	return b
}

func (a *api) writeErr(w http.ResponseWriter, r *http.Request, route string, err error) {
	e := &service.Error{Status: 401, Code: "unauthorized", Message: "missing bearer API key"}
	if err != nil {
		e = a.s.Report(r.Context(), route, err)
	}
	writeRaw(w, e.Status, "application/json", errBody(e))
}

func writeRaw(w http.ResponseWriter, status int, ct string, b []byte) {
	w.Header().Set("Content-Type", ct)
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	_, _ = w.Write(b) //nolint:gosec // G705: b is JSON, PDF or ZIP with an explicit non-HTML Content-Type and nosniff
}

func decode(body []byte, v any) error {
	if err := json.Unmarshal(body, v); err != nil {
		return &service.Error{Status: 400, Code: "invalid_request", Message: "body must be valid JSON: " + err.Error()}
	}
	return nil
}

func (a *api) createDocument(r *http.Request, app string, body []byte) (status int, resp any, err error) {
	var parts [][]byte
	switch mt, params, _ := mime.ParseMediaType(r.Header.Get("Content-Type")); mt {
	case "application/pdf":
	case "multipart/form-data":
		mr := multipart.NewReader(bytes.NewReader(body), params["boundary"])
		for {
			p, perr := mr.NextPart()
			if errors.Is(perr, io.EOF) {
				break
			}
			var b []byte
			if perr == nil && p.FormName() == "pdf" {
				b, perr = io.ReadAll(p)
				parts = append(parts, b)
			}
			if perr != nil {
				return 0, nil, &service.Error{Status: 400, Code: "invalid_request", Message: "malformed multipart body"}
			}
		}
		if parts == nil {
			return 0, nil, &service.Error{Status: 400, Code: "invalid_request", Message: "at least one pdf part is required"}
		}
	default:
		return 0, nil, &service.Error{Status: 415, Code: "unsupported_media_type", Message: "Content-Type must be application/pdf or multipart/form-data"}
	}
	d, err := a.s.CreateDocument(r.Context(), app, body, parts, r.Header.Get("X-Expected-SHA256"))
	return 201, d, err
}

func (a *api) createRequest(r *http.Request, app string, body []byte) (status int, resp any, err error) {
	var in client.CreateSigningRequest
	if derr := decode(body, &in); derr != nil {
		return 0, nil, derr
	}
	v, err := a.s.CreateRequest(r.Context(), app, &in)
	return 201, v, err
}

func (a *api) issue(r *http.Request, app string, _ []byte) (status int, resp any, err error) {
	v, err := a.s.Issue(r.Context(), app, r.PathValue("id"))
	return 200, v, err
}

func (a *api) revoke(r *http.Request, app string, body []byte) (status int, resp any, err error) {
	var in client.Revoke
	if derr := decode(body, &in); derr != nil {
		return 0, nil, derr
	}
	v, err := a.s.Revoke(r.Context(), app, r.PathValue("id"), in.Reason)
	return 200, v, err
}

func (a *api) createSession(r *http.Request, app string, body []byte) (status int, resp any, err error) {
	var in struct {
		Assertion json.RawMessage `json:"assertion"`
		ReturnURL string          `json:"return_url"`
	}
	if derr := decode(body, &in); derr != nil {
		return 0, nil, derr
	}
	v, err := a.s.CreateSession(r.Context(), app, r.PathValue("id"), r.PathValue("signer"), in.Assertion, in.ReturnURL)
	return 201, v, err
}

func (a *api) getRequest(r *http.Request, app string, _ []byte) (status int, resp any, err error) {
	v, err := a.s.GetRequest(r.Context(), app, r.PathValue("id"))
	return 200, v, err
}

func (a *api) listRequests(r *http.Request, app string, _ []byte) (status int, resp any, err error) {
	var since time.Time
	if v := r.URL.Query().Get("updated_since"); v != "" {
		t, perr := time.Parse(time.RFC3339Nano, v)
		if perr != nil {
			return 0, nil, &service.Error{Status: 400, Code: "invalid_request", Message: "updated_since must be RFC 3339"}
		}
		since = t
	}
	v, err := a.s.ListRequests(r.Context(), app, since, r.URL.Query().Get("cursor"))
	return 200, v, err
}

func (a *api) artifact(r *http.Request, app string, _ []byte) (status int, resp any, err error) {
	name := r.PathValue("name")
	b, err := a.s.Artifact(r.Context(), app, r.PathValue("id"), name)
	ct := "application/pdf"
	if name == "evidence.zip" {
		ct = "application/zip"
	}
	return 200, file{ct, b}, err
}

func (a *api) failedDeliveries(r *http.Request, app string, _ []byte) (status int, resp any, err error) {
	if r.URL.Query().Get("state") != "failed" {
		return 0, nil, &service.Error{Status: 400, Code: "invalid_request", Message: "state=failed is required"}
	}
	d, err := a.s.FailedDeliveries(r.Context(), app)
	return 200, client.WebhookDeliveryList{Data: d}, err
}

func (a *api) verify(r *http.Request, _ string, body []byte) (status int, resp any, err error) {
	bad := func(m string) (status int, resp any, err error) {
		return 0, nil, &service.Error{Status: 400, Code: "invalid_request", Message: m}
	}
	mt, params, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mt != "multipart/form-data" {
		return bad("body must be multipart/form-data with a pdf part and an optional evidence part")
	}
	parts := map[string][]byte{}
	mr := multipart.NewReader(bytes.NewReader(body), params["boundary"])
	for {
		p, perr := mr.NextPart()
		if errors.Is(perr, io.EOF) {
			break
		}
		if perr != nil {
			return bad("malformed multipart body")
		}
		if name := p.FormName(); name == "pdf" || name == "evidence" {
			if parts[name], perr = io.ReadAll(p); perr != nil {
				return bad("malformed multipart body")
			}
		}
	}
	k := a.s.Keys()
	opts := verify.Options{KeyListRoot: k.RootThumbprint, SealRoots: k.SealRoots, TSARoots: k.TSARoots}
	pdf, ev := parts["pdf"], parts["evidence"]
	switch {
	case pdf == nil:
		return bad("the pdf part is required")
	case int64(len(pdf)) > a.maxPDF:
		return 0, nil, &service.Error{Status: 413, Code: "pdf_too_large", Message: "the pdf is larger than the upload limit"}
	case ev == nil:
		return a.withTimeout(r.Context(), func() any { return verify.PDF(pdf, opts) })
	}
	files, zerr := evidence.ReadZip(ev, evidence.DefaultLimits)
	if zerr == nil && !bytes.Equal(files[evidence.FileFinal], pdf) {
		return 0, nil, &service.Error{Status: 422, Code: "pdf_evidence_mismatch", Message: "the pdf is not the final.pdf of this evidence package"}
	}
	return a.withTimeout(r.Context(), func() any { return verify.Package(ev, opts) })
}

// withTimeout runs the verification, which takes no context, and gives up
// waiting after verifyTimeout or when the client goes away. The abandoned
// goroutine finishes on its own and keeps its slot until then.
func (a *api) withTimeout(ctx context.Context, run func() any) (status int, resp any, err error) {
	select {
	case a.verifySlots <- struct{}{}:
	default:
		return 0, nil, errVerifyBusy
	}
	done := make(chan any, 1)
	go func() {
		defer func() { <-a.verifySlots }()
		done <- run()
	}()
	timer := time.NewTimer(verifyTimeout)
	defer timer.Stop()
	select {
	case rep := <-done:
		return 200, rep, nil
	case <-timer.C:
		return 0, nil, &service.Error{Status: 504, Code: "verify_timeout", Message: "verification took too long"}
	case <-ctx.Done():
		return 0, nil, fmt.Errorf("verify: %w", ctx.Err())
	}
}
