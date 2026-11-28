// Package httpapi serves the Inkless API v1 (api/openapi.yaml).
package httpapi

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"strings"
	"time"

	"github.com/edgar4/inkless/client"
	"github.com/edgar4/inkless/evidence"
	"github.com/edgar4/inkless/internal/service"
	"github.com/edgar4/inkless/verify"
)

const (
	jsonLimit   = 64 << 10
	verifyLimit = 128 << 20
)

type api struct{ s *service.Service }

type file struct {
	contentType string
	data        []byte
}

type handler func(r *http.Request, app string, body []byte) (int, any, error)

// Register adds the API routes to mux.
func Register(mux *http.ServeMux, s *service.Service, maxPDF int64) {
	a := &api{s}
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
	mux.HandleFunc("GET /.well-known/inkless/keys.json", func(w http.ResponseWriter, r *http.Request) {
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
			writeErr(w, err)
			return
		}
		var body []byte
		idem := r.Header.Get("Idempotency-Key")
		if post {
			if body, err = io.ReadAll(http.MaxBytesReader(w, r.Body, limit)); err != nil {
				writeErr(w, &service.Error{Status: 413, Code: "body_too_large", Message: "request body too large"})
				return
			}
			if idem == "" {
				_, err := a.s.IdempotencyBegin(ctx, app, "", nil)
				writeErr(w, err)
				return
			}
		}
		if post && store {
			h := sha256.New()
			h.Write([]byte(r.Method + " " + r.URL.Path + "\n" + r.Header.Get("Content-Type") + "\n" + r.Header.Get("X-Expected-Sha256") + "\n"))
			h.Write(body)
			stored, err := a.s.IdempotencyBegin(ctx, app, idem, h.Sum(nil))
			if err != nil {
				writeErr(w, err)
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
		if err != nil {
			e := service.AsError(err)
			status, out = e.Status, errBody(e)
		} else if f, ok := resp.(file); ok {
			ct, out = f.contentType, f.data
		} else {
			out, _ = json.Marshal(resp)
		}
		if post && store {
			if err := a.s.IdempotencyEnd(ctx, app, idem, status, out); err != nil {
				writeErr(w, err)
				return
			}
		}
		writeRaw(w, status, ct, out)
	})
}

func errBody(e *service.Error) []byte {
	b, _ := json.Marshal(map[string]client.Error{"error": {Code: e.Code, Message: e.Message}})
	return b
}

func writeErr(w http.ResponseWriter, err error) {
	e := service.AsError(err)
	if err == nil {
		e = &service.Error{Status: 401, Code: "unauthorized", Message: "missing bearer API key"}
	}
	writeRaw(w, e.Status, "application/json", errBody(e))
}

func writeRaw(w http.ResponseWriter, status int, ct string, b []byte) {
	w.Header().Set("Content-Type", ct)
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_, _ = w.Write(b)
}

func decode(body []byte, v any) error {
	if err := json.Unmarshal(body, v); err != nil {
		return &service.Error{Status: 400, Code: "invalid_request", Message: "body must be valid JSON: " + err.Error()}
	}
	return nil
}

func (a *api) createDocument(r *http.Request, app string, body []byte) (int, any, error) {
	if mt, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type")); mt != "application/pdf" {
		return 0, nil, &service.Error{Status: 415, Code: "unsupported_media_type", Message: "Content-Type must be application/pdf"}
	}
	d, err := a.s.CreateDocument(r.Context(), app, body, r.Header.Get("X-Expected-SHA256"))
	return 201, d, err
}

func (a *api) createRequest(r *http.Request, app string, body []byte) (int, any, error) {
	var in client.CreateSigningRequest
	if err := decode(body, &in); err != nil {
		return 0, nil, err
	}
	v, err := a.s.CreateRequest(r.Context(), app, in)
	return 201, v, err
}

func (a *api) issue(r *http.Request, app string, _ []byte) (int, any, error) {
	v, err := a.s.Issue(r.Context(), app, r.PathValue("id"))
	return 200, v, err
}

func (a *api) revoke(r *http.Request, app string, body []byte) (int, any, error) {
	var in client.Revoke
	if err := decode(body, &in); err != nil {
		return 0, nil, err
	}
	v, err := a.s.Revoke(r.Context(), app, r.PathValue("id"), in.Reason)
	return 200, v, err
}

func (a *api) createSession(r *http.Request, app string, body []byte) (int, any, error) {
	var in struct {
		Assertion json.RawMessage `json:"assertion"`
		ReturnURL string          `json:"return_url"`
	}
	if err := decode(body, &in); err != nil {
		return 0, nil, err
	}
	v, err := a.s.CreateSession(r.Context(), app, r.PathValue("id"), r.PathValue("signer"), in.Assertion, in.ReturnURL)
	return 201, v, err
}

func (a *api) getRequest(r *http.Request, app string, _ []byte) (int, any, error) {
	v, err := a.s.GetRequest(r.Context(), app, r.PathValue("id"))
	return 200, v, err
}

func (a *api) listRequests(r *http.Request, app string, _ []byte) (int, any, error) {
	var since time.Time
	if v := r.URL.Query().Get("updated_since"); v != "" {
		t, err := time.Parse(time.RFC3339Nano, v)
		if err != nil {
			return 0, nil, &service.Error{Status: 400, Code: "invalid_request", Message: "updated_since must be RFC 3339"}
		}
		since = t
	}
	v, err := a.s.ListRequests(r.Context(), app, since, r.URL.Query().Get("cursor"))
	return 200, v, err
}

func (a *api) artifact(r *http.Request, app string, _ []byte) (int, any, error) {
	name := r.PathValue("name")
	b, err := a.s.Artifact(r.Context(), app, r.PathValue("id"), name)
	ct := "application/pdf"
	if name == "evidence.zip" {
		ct = "application/zip"
	}
	return 200, file{ct, b}, err
}

func (a *api) failedDeliveries(r *http.Request, app string, _ []byte) (int, any, error) {
	if r.URL.Query().Get("state") != "failed" {
		return 0, nil, &service.Error{Status: 400, Code: "invalid_request", Message: "state=failed is required"}
	}
	d, err := a.s.FailedDeliveries(r.Context(), app)
	return 200, client.WebhookDeliveryList{Data: d}, err
}

func (a *api) verify(r *http.Request, _ string, body []byte) (int, any, error) {
	bad := func(m string) (int, any, error) {
		return 0, nil, &service.Error{Status: 400, Code: "invalid_request", Message: m}
	}
	mt, params, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mt != "multipart/form-data" {
		return bad("body must be multipart/form-data with a pdf part and an optional evidence part")
	}
	parts := map[string][]byte{}
	mr := multipart.NewReader(bytes.NewReader(body), params["boundary"])
	for {
		p, err := mr.NextPart()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return bad("malformed multipart body")
		}
		if name := p.FormName(); name == "pdf" || name == "evidence" {
			if parts[name], err = io.ReadAll(p); err != nil {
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
	case ev == nil:
		return 200, verify.PDF(pdf, opts), nil
	}
	files, err := evidence.ReadZip(ev, evidence.DefaultLimits)
	if err == nil && !bytes.Equal(files[evidence.FileFinal], pdf) {
		return 0, nil, &service.Error{Status: 422, Code: "pdf_evidence_mismatch", Message: "the pdf is not the final.pdf of this evidence package"}
	}
	return 200, verify.Package(ev, opts), nil
}
