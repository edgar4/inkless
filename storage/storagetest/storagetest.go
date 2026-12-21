// Package storagetest is the conformance suite for storage drivers. A
// driver's test calls Run with a function that returns a fresh, empty store.
package storagetest

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/edgar4/inkless/storage"
)

// Run checks the storage.Tx contract on stores returned by open.
func Run(t *testing.T, open func(t *testing.T) storage.Store) {
	for _, tc := range []struct {
		name string
		fn   func(*testing.T, storage.Store)
	}{
		{"Requests", testRequests},
		{"Concurrency", testConcurrency},
		{"Events", testEvents},
		{"Sessions", testSessions},
		{"Deliveries", testDeliveries},
		{"Idempotency", testIdempotency},
		{"Artifacts", testArtifacts},
		{"Legacy content", testLegacyContent},
		{"Applications", testApplications},
		{"Constraints", testConstraints},
		{"Settings", testSettings},
		{"Invites", testInvites},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := open(t)
			t.Cleanup(func() {
				if err := s.Close(); err != nil {
					t.Errorf("close: %v", err)
				}
			})
			tc.fn(t, s)
		})
	}
}

var t0 = time.Date(2026, 11, 28, 12, 0, 0, 123456000, time.UTC)

func tx(ctx context.Context, t *testing.T, s storage.Store, fn func(storage.Tx) error) {
	t.Helper()
	if err := s.Tx(ctx, fn); err != nil {
		t.Fatal(err)
	}
}

func seed(t *testing.T, s storage.Store, n int) []string {
	t.Helper()
	ctx := t.Context()
	var ids []string
	tx(ctx, t, s, func(x storage.Tx) error {
		if _, err := x.Application(ctx, "app_1"); errors.Is(err, storage.ErrNotFound) {
			if err := x.InsertApplication(ctx, storage.Application{ID: "app_1", Name: "Synthetic", AllowedOrigins: []string{"https://a.example.test"}, CreatedAt: t0}); err != nil {
				return err
			}
			if err := x.InsertDocument(ctx, storage.Document{ID: "doc_1", ApplicationID: "app_1", SHA256: "00", Size: 3, Pages: 1, CreatedAt: t0}, []byte("pdf")); err != nil {
				return err
			}
		}
		for i := range n {
			r := &storage.Request{
				ID: fmt.Sprintf("req_%d", i), ApplicationID: "app_1", DocumentID: "doc_1", State: "issued",
				Routing: "parallel", Assurance: "email_code", ConsentVersion: "v1", Locale: "en", ExpiresAt: t0.Add(time.Duration(i) * time.Hour),
				Metadata: []byte("{}"), CreatedAt: t0, UpdatedAt: t0.Add(time.Duration(i%2) * time.Second),
				Signers: []storage.Signer{{Ref: "b", Name: "B", Email: "b@example.test", Order: 2, State: "waiting"}, {Ref: "a", Name: "A", Email: "a@example.test", Order: 1, State: "ready"}},
			}
			if err := x.InsertRequest(ctx, r); err != nil {
				return err
			}
			ids = append(ids, r.ID)
		}
		return nil
	})
	return ids
}

func testRequests(t *testing.T, s storage.Store) {
	ctx := t.Context()
	ids := seed(t, s, 3)
	tx(ctx, t, s, func(x storage.Tx) error {
		r, err := x.Request(ctx, ids[0])
		if err != nil {
			return err
		}
		if r.Version != 1 || len(r.Signers) != 2 || r.Signers[0].Ref != "a" || !r.CreatedAt.Equal(t0) || r.IssuedAt != nil || string(r.Metadata) != "{}" {
			t.Errorf("read back %+v", r)
		}
		stale := *r
		r.State, r.Sequence, r.IssuedAt = "partially_signed", 3, &t0
		r.Signers[0].State, r.Signers[0].SignedAt = "signed", &t0
		if err = x.UpdateRequest(ctx, r); err != nil || r.Version != 2 {
			t.Errorf("update: %v version %d", err, r.Version)
		}
		if err = x.UpdateRequest(ctx, &stale); !errors.Is(err, storage.ErrConflict) {
			t.Errorf("stale update: %v", err)
		}
		got, _ := x.Request(ctx, ids[0])
		if got.State != "partially_signed" || got.Signers[0].SignedAt == nil || !got.IssuedAt.Equal(t0) || got.Version != 2 {
			t.Errorf("after update %+v", got)
		}
		if _, err = x.Request(ctx, "missing"); !errors.Is(err, storage.ErrNotFound) {
			t.Errorf("missing: %v", err)
		}
		over, err := x.OverdueRequests(ctx, t0.Add(90*time.Minute), 10)
		if err != nil || len(over) != 2 || over[0] != ids[0] || over[1] != ids[1] {
			t.Errorf("overdue %v %v", over, err)
		}
		var page []string
		after, afterID := time.Time{}, ""
		for {
			got, err := x.ListRequests(ctx, "app_1", after, afterID, 1)
			if err != nil || len(got) == 0 {
				break
			}
			r, _ := x.Request(ctx, got[0])
			page, after, afterID = append(page, got[0]), r.UpdatedAt, r.ID
		}
		if len(page) != 3 {
			t.Errorf("paged %v", page)
		}
		return nil
	})
}

func testConcurrency(t *testing.T, s storage.Store) {
	ctx := t.Context()
	id := seed(t, s, 1)[0]
	const n = 8
	var wg sync.WaitGroup
	for range n {
		wg.Go(func() {
			for {
				err := s.Tx(ctx, func(x storage.Tx) error {
					r, err := x.Request(ctx, id)
					if err != nil {
						return err
					}
					r.Sequence++
					if err := x.UpdateRequest(ctx, r); err != nil {
						return err
					}
					return x.InsertEvents(ctx, []storage.Event{{ID: fmt.Sprintf("evt_%s_%d", id, r.Sequence), RequestID: id, Seq: r.Sequence, Type: "t", At: t0, Raw: []byte("{}")}})
				})
				if errors.Is(err, storage.ErrConflict) {
					continue
				}
				if err != nil {
					t.Error(err)
				}
				return
			}
		})
	}
	wg.Wait()
	tx(ctx, t, s, func(x storage.Tx) error {
		r, _ := x.Request(ctx, id)
		ev, err := x.Events(ctx, id)
		if r.Sequence != n || len(ev) != n || r.Version != n+1 {
			t.Errorf("sequence %d, %d events, version %d, %v", r.Sequence, len(ev), r.Version, err)
		}
		return nil
	})
}

func testEvents(t *testing.T, s storage.Store) {
	ctx := t.Context()
	id := seed(t, s, 1)[0]
	tx(ctx, t, s, func(x storage.Tx) error {
		return x.InsertEvents(ctx, []storage.Event{{ID: "evt_2", RequestID: id, Seq: 2, Type: "b", At: t0, Raw: []byte("2")}, {ID: "evt_1", RequestID: id, Seq: 1, Type: "a", At: t0, Raw: []byte("1")}})
	})
	err := s.Tx(ctx, func(x storage.Tx) error {
		return x.InsertEvents(ctx, []storage.Event{{ID: "evt_3", RequestID: id, Seq: 2, Type: "c", At: t0, Raw: []byte("3")}})
	})
	if !errors.Is(err, storage.ErrConflict) {
		t.Errorf("duplicate seq: %v", err)
	}
	tx(ctx, t, s, func(x storage.Tx) error {
		ev, err := x.Events(ctx, id)
		if err != nil || len(ev) != 2 || ev[0].Seq != 1 || string(ev[1].Raw) != "2" || !ev[0].At.Equal(t0) {
			t.Errorf("%+v %v", ev, err)
		}
		return nil
	})
}

func testSessions(t *testing.T, s storage.Store) {
	ctx := t.Context()
	id := seed(t, s, 1)[0]
	tx(ctx, t, s, func(x storage.Tx) error {
		ss := &storage.Session{
			ID: "ses_1", TokenHash: []byte("tok"), RequestID: id, SignerRef: "a", Assertion: []byte("{}"), ReturnURL: "https://a.example.test/x",
			Nonce: "n", CreatedAt: t0, LinkExpiresAt: t0.Add(time.Minute),
		}
		if err := x.InsertSession(ctx, ss); err != nil {
			return err
		}
		if _, err := x.SessionByBrowser(ctx, nil); !errors.Is(err, storage.ErrNotFound) {
			t.Errorf("empty browser hash: %v", err)
		}
		stale := *ss
		ss.OpenedAt, ss.BrowserHash, ss.CodeSends = &t0, []byte("br"), 1
		if err := x.UpdateSession(ctx, ss); err != nil {
			return err
		}
		if err := x.UpdateSession(ctx, &stale); !errors.Is(err, storage.ErrConflict) {
			t.Errorf("stale session: %v", err)
		}
		got, err := x.SessionByBrowser(ctx, []byte("br"))
		if err != nil || got.ID != "ses_1" || got.CodeSends != 1 || got.Version != 2 {
			t.Errorf("%+v %v", got, err)
		}
		for i, cid := range []string{"chl_a", "chl_b"} {
			err = x.InsertChallenge(ctx, &storage.Challenge{ID: cid, SessionID: "ses_1", CodeHash: []byte("h"), CreatedAt: t0.Add(time.Duration(i) * time.Second), ExpiresAt: t0.Add(time.Hour)})
			if err != nil {
				return err
			}
		}
		c, err := x.LatestChallenge(ctx, "ses_1")
		if err != nil || c.ID != "chl_b" {
			t.Errorf("latest %+v %v", c, err)
		}
		stalec := *c
		c.Attempts, c.PassedAt = 1, &t0
		if err := x.UpdateChallenge(ctx, c); err != nil {
			return err
		}
		if err := x.UpdateChallenge(ctx, &stalec); !errors.Is(err, storage.ErrConflict) {
			t.Errorf("stale challenge: %v", err)
		}
		if _, err := x.LatestChallenge(ctx, "ses_none"); !errors.Is(err, storage.ErrNotFound) {
			t.Errorf("no challenge: %v", err)
		}
		return nil
	})
}

func testDeliveries(t *testing.T, s storage.Store) {
	ctx := t.Context()
	id := seed(t, s, 1)[0]
	tx(ctx, t, s, func(x storage.Tx) error {
		var ev []storage.Event
		var ds []storage.Delivery
		for i, typ := range []string{"request.issued", "signer.ready", "request.completed"} {
			eid := fmt.Sprintf("evt_d%d", i)
			ev = append(ev, storage.Event{ID: eid, RequestID: id, Seq: int64(i + 1), Type: typ, At: t0, Raw: []byte("{}")})
			ds = append(ds, storage.Delivery{EventID: eid, ApplicationID: "app_1", RequestID: id, Type: typ, Seq: int64(i + 1), Payload: []byte("{}"), NextAttemptAt: t0, CreatedAt: t0})
		}
		if err := x.InsertEvents(ctx, ev); err != nil {
			return err
		}
		return x.InsertDeliveries(ctx, ds)
	})
	due := func() []storage.Delivery {
		var out []storage.Delivery
		tx(ctx, t, s, func(x storage.Tx) error {
			var err error
			out, err = x.DueDeliveries(ctx, t0, 10)
			return err
		})
		return out
	}
	deliver := func(d storage.Delivery) {
		tx(ctx, t, s, func(x storage.Tx) error {
			prev := d.NextAttemptAt
			d.Attempts, d.DeliveredAt = d.Attempts+1, &t0
			return x.UpdateDelivery(ctx, &d, prev)
		})
	}
	d := due()
	if len(d) != 1 || d[0].Seq != 1 {
		t.Fatalf("head of line: %+v", d)
	}
	err := s.Tx(ctx, func(x storage.Tx) error {
		c := d[0]
		c.Attempts = 9
		return x.UpdateDelivery(ctx, &c, t0.Add(time.Second))
	})
	if !errors.Is(err, storage.ErrConflict) {
		t.Errorf("stale claim: %v", err)
	}
	deliver(d[0])
	d = due()
	if len(d) != 1 || d[0].Seq != 2 {
		t.Fatalf("second: %+v", d)
	}
	deliver(d[0])
	if d = due(); len(d) != 0 {
		t.Fatalf("completed before artifacts: %+v", d)
	}
	tx(ctx, t, s, func(x storage.Tx) error {
		return x.InsertArtifacts(ctx, storage.Artifacts{RequestID: id, FinalPDFSHA256: "f0", EvidenceSHA256: "e0", CreatedAt: t0})
	})
	d = due()
	if len(d) != 1 || d[0].Type != "request.completed" {
		t.Fatalf("completed: %+v", d)
	}
	tx(ctx, t, s, func(x storage.Tx) error {
		c := d[0]
		c.FailedAt, c.LastError = &t0, "gave up"
		if err := x.UpdateDelivery(ctx, &c, d[0].NextAttemptAt); err != nil {
			return err
		}
		f, err := x.FailedDeliveries(ctx, "app_1", 10)
		if err != nil || len(f) != 1 || f[0].LastError != "gave up" {
			t.Errorf("failed %+v %v", f, err)
		}
		return nil
	})
}

func testIdempotency(t *testing.T, s storage.Store) {
	ctx := t.Context()
	seed(t, s, 0)
	tx(ctx, t, s, func(x storage.Tx) error {
		k := storage.Idempotency{ApplicationID: "app_1", Key: "K", RequestHash: []byte("h"), CreatedAt: t0}
		if ok, err := x.InsertIdempotency(ctx, k); !ok || err != nil {
			t.Errorf("first insert %v %v", ok, err)
		}
		if ok, err := x.InsertIdempotency(ctx, k); ok || err != nil {
			t.Errorf("second insert %v %v", ok, err)
		}
		k.Key = "k"
		if ok, err := x.InsertIdempotency(ctx, k); !ok || err != nil {
			t.Errorf("keys are case-sensitive: %v %v", ok, err)
		}
		if ok, err := x.ReclaimIdempotency(ctx, "app_1", "K", t0, t0.Add(time.Minute)); ok || err != nil {
			t.Errorf("reclaim a fresh key %v %v", ok, err)
		}
		if ok, err := x.ReclaimIdempotency(ctx, "app_1", "K", t0.Add(time.Second), t0.Add(time.Minute)); !ok || err != nil {
			t.Errorf("reclaim a stale key %v %v", ok, err)
		}
		if ok, err := x.ReclaimIdempotency(ctx, "app_1", "K", t0.Add(time.Second), t0.Add(time.Minute)); ok || err != nil {
			t.Errorf("reclaim twice %v %v", ok, err)
		}
		if err := x.CompleteIdempotency(ctx, "app_1", "K", 201, []byte("body")); err != nil {
			return err
		}
		got, err := x.Idempotency(ctx, "app_1", "K")
		if err != nil || got.Status != 201 || string(got.Response) != "body" {
			t.Errorf("%+v %v", got, err)
		}
		if ok, err := x.ReclaimIdempotency(ctx, "app_1", "K", t0.Add(time.Hour), t0.Add(time.Hour)); ok || err != nil {
			t.Errorf("reclaim a completed key %v %v", ok, err)
		}
		if err := x.PruneIdempotency(ctx, t0.Add(2*time.Minute)); err != nil {
			return err
		}
		if _, err := x.Idempotency(ctx, "app_1", "K"); !errors.Is(err, storage.ErrNotFound) {
			t.Errorf("pruned: %v", err)
		}
		return nil
	})
}

func testArtifacts(t *testing.T, s storage.Store) {
	ctx := t.Context()
	id := seed(t, s, 1)[0]
	tx(ctx, t, s, func(x storage.Tx) error {
		r, _ := x.Request(ctx, id)
		r.State = "completed"
		if err := x.UpdateRequest(ctx, r); err != nil {
			return err
		}
		if u, err := x.UnsealedRequests(ctx, t0, 10); err != nil || len(u) != 1 {
			t.Errorf("unsealed %v %v", u, err)
		}
		if ok, err := x.ClaimSeal(ctx, id, t0, t0.Add(time.Minute)); !ok || err != nil {
			t.Errorf("claim %v %v", ok, err)
		}
		if ok, err := x.ClaimSeal(ctx, id, t0.Add(time.Second), t0.Add(time.Minute)); ok || err != nil {
			t.Errorf("claim while claimed %v %v", ok, err)
		}
		if u, _ := x.UnsealedRequests(ctx, t0, 10); len(u) != 0 {
			t.Errorf("claimed but listed %v", u)
		}
		if u, _ := x.UnsealedRequests(ctx, t0.Add(time.Minute), 10); len(u) != 1 {
			t.Errorf("claim ended but not listed %v", u)
		}
		if ok, err := x.BlobReferenced(ctx, "first"); ok || err != nil {
			t.Errorf("unreferenced blob %v %v", ok, err)
		}
		for _, f := range []string{"first", "second"} {
			if err := x.InsertArtifacts(ctx, storage.Artifacts{RequestID: id, FinalPDFSHA256: f, EvidenceSHA256: f + "-e", CreatedAt: t0}); err != nil {
				return err
			}
		}
		a, err := x.Artifacts(ctx, id)
		if err != nil || a.FinalPDFSHA256 != "first" || a.EvidenceSHA256 != "first-e" || len(a.FinalPDF) != 0 || len(a.Evidence) != 0 {
			t.Errorf("%v %v", a, err)
		}
		if u, _ := x.UnsealedRequests(ctx, t0.Add(time.Hour), 10); len(u) != 0 {
			t.Errorf("still unsealed %v", u)
		}
		if ok, err := x.ClaimSeal(ctx, id, t0.Add(time.Hour), t0.Add(2*time.Hour)); ok || err != nil {
			t.Errorf("claim after sealing %v %v", ok, err)
		}
		for _, sum := range []string{"first", "first-e", "00"} {
			if ok, err := x.BlobReferenced(ctx, sum); !ok || err != nil {
				t.Errorf("artifact blob %s: %v %v", sum, ok, err)
			}
		}
		return nil
	})
}

func testLegacyContent(t *testing.T, s storage.Store) {
	ctx := t.Context()
	ids := seed(t, s, 1)
	tx(ctx, t, s, func(x storage.Tx) error {
		if err := x.InsertDocument(ctx, storage.Document{ID: "doc_2", ApplicationID: "app_1", SHA256: "11", Size: 3, Pages: 1, CreatedAt: t0}, nil); err != nil {
			return err
		}
		for id, want := range map[string]string{"doc_1": "pdf", "doc_2": ""} {
			if b, err := x.DocumentContent(ctx, id); err != nil || string(b) != want {
				t.Errorf("%s: %q %v", id, b, err)
			}
		}
		if _, err := x.DocumentContent(ctx, "doc_missing"); !errors.Is(err, storage.ErrNotFound) {
			t.Errorf("missing document: %v", err)
		}
		return x.InsertArtifacts(ctx, storage.Artifacts{RequestID: ids[0], FinalPDF: []byte("f"), Evidence: []byte("e"), CreatedAt: t0})
	})
	tx(ctx, t, s, func(x storage.Tx) error {
		a, err := x.Artifacts(ctx, ids[0])
		if err != nil || string(a.FinalPDF) != "f" || string(a.Evidence) != "e" || a.FinalPDFSHA256 != "" || a.EvidenceSHA256 != "" {
			t.Errorf("%+v %v", a, err)
		}
		return nil
	})
}

func testApplications(t *testing.T, s storage.Store) {
	ctx := t.Context()
	seed(t, s, 0)
	tx(ctx, t, s, func(x storage.Tx) error {
		if err := x.InsertAPIKey(ctx, storage.APIKey{Hash: []byte("key"), ApplicationID: "app_1", CreatedAt: t0}); err != nil {
			return err
		}
		if app, err := x.APIKeyApplication(ctx, []byte("key")); err != nil || app != "app_1" {
			t.Errorf("key %q %v", app, err)
		}
		if err := x.RevokeAPIKeys(ctx, "app_1", t0); err != nil {
			return err
		}
		if _, err := x.APIKeyApplication(ctx, []byte("key")); !errors.Is(err, storage.ErrNotFound) {
			t.Errorf("revoked key: %v", err)
		}
		exp := t0.Add(time.Hour)
		for i, sec := range []string{"whsec_old", "whsec_new"} {
			if err := x.InsertWebhookSecret(ctx, storage.WebhookSecret{ApplicationID: "app_1", Secret: sec, CreatedAt: t0.Add(time.Duration(i) * time.Second)}); err != nil {
				return err
			}
		}
		if err := x.ExpireWebhookSecrets(ctx, "app_1", exp); err != nil {
			return err
		}
		if err := x.InsertWebhookSecret(ctx, storage.WebhookSecret{ApplicationID: "app_1", Secret: "whsec_next", CreatedAt: t0.Add(time.Minute)}); err != nil {
			return err
		}
		if w, err := x.WebhookSecrets(ctx, "app_1", t0); err != nil || len(w) != 3 || w[0].Secret != "whsec_old" {
			t.Errorf("secrets now %+v %v", w, err)
		}
		if w, err := x.WebhookSecrets(ctx, "app_1", exp); err != nil || len(w) != 1 || w[0].Secret != "whsec_next" {
			t.Errorf("secrets later %+v %v", w, err)
		}
		a, err := x.Application(ctx, "app_1")
		if err != nil {
			return err
		}
		if a.Theme != nil {
			t.Errorf("new app theme: %q", a.Theme)
		}
		a.WebhookURL, a.AllowedOrigins = "https://hooks.example.test/x", []string{"https://a.example.test", "https://b.example.test"}
		a.Theme = []byte(`{"text":"#111111"}`)
		err = x.UpdateApplication(ctx, *a)
		if err != nil {
			return err
		}
		if err = x.UpdateApplication(ctx, *a); err != nil {
			t.Errorf("update without changes: %v", err)
		}
		if err = x.UpdateApplication(ctx, storage.Application{ID: "app_missing"}); !errors.Is(err, storage.ErrNotFound) {
			t.Errorf("update missing: %v", err)
		}
		all, err := x.Applications(ctx)
		if err != nil || len(all) != 1 || len(all[0].AllowedOrigins) != 2 || all[0].WebhookURL == "" || string(all[0].Theme) != `{"text":"#111111"}` {
			t.Errorf("%+v %v", all, err)
		}
		return nil
	})
}

func testConstraints(t *testing.T, s storage.Store) {
	ctx := t.Context()
	seed(t, s, 0)
	key := storage.APIKey{Hash: []byte("key"), ApplicationID: "app_1", CreatedAt: t0}
	tx(ctx, t, s, func(x storage.Tx) error { return x.InsertAPIKey(ctx, key) })
	err := s.Tx(ctx, func(x storage.Tx) error { return x.InsertAPIKey(ctx, key) })
	if !errors.Is(err, storage.ErrConflict) {
		t.Errorf("duplicate key: %v", err)
	}
	key.Hash, key.ApplicationID = []byte("other"), "app_unknown"
	err = s.Tx(ctx, func(x storage.Tx) error { return x.InsertAPIKey(ctx, key) })
	if err == nil || errors.Is(err, storage.ErrConflict) {
		t.Errorf("foreign key violation: %v", err)
	}
}

func testSettings(t *testing.T, s storage.Store) {
	ctx := t.Context()
	tx(ctx, t, s, func(x storage.Tx) error {
		if _, err := x.Setting(ctx, "secret"); !errors.Is(err, storage.ErrNotFound) {
			t.Errorf("missing: %v", err)
		}
		if ok, err := x.InsertSetting(ctx, "secret", []byte("one")); !ok || err != nil {
			t.Errorf("insert %v %v", ok, err)
		}
		if ok, err := x.InsertSetting(ctx, "secret", []byte("two")); ok || err != nil {
			t.Errorf("second insert %v %v", ok, err)
		}
		if err := x.PutSetting(ctx, "list", []byte("a")); err != nil {
			return err
		}
		if err := x.PutSetting(ctx, "list", []byte("b")); err != nil {
			return err
		}
		a, _ := x.Setting(ctx, "secret")
		b, _ := x.Setting(ctx, "list")
		if string(a) != "one" || string(b) != "b" {
			t.Errorf("%q %q", a, b)
		}
		return nil
	})
}

func testInvites(t *testing.T, s storage.Store) {
	ctx := t.Context()
	id := seed(t, s, 1)[0]
	due, later := t0.Add(time.Minute), t0.Add(time.Hour)
	tx(ctx, t, s, func(x storage.Tx) error {
		if refs, err := x.DueInvites(ctx, later, 10); err != nil || len(refs) != 0 {
			t.Errorf("nothing queued: %v %v", refs, err)
		}
		if err := x.SetInvite(ctx, id, "a", nil, &due); err != nil {
			return err
		}
		if err := x.SetInvite(ctx, id, "missing", nil, &due); err == nil {
			t.Errorf("unknown signer: %v", err)
		}
		if refs, err := x.DueInvites(ctx, t0, 10); err != nil || len(refs) != 0 {
			t.Errorf("not yet due: %v %v", refs, err)
		}
		refs, err := x.DueInvites(ctx, due, 10)
		if err != nil || len(refs) != 1 || refs[0] != (storage.SignerRef{RequestID: id, Ref: "a"}) {
			t.Errorf("due: %v %v", refs, err)
		}
		if ok, cerr := x.ClaimInvite(ctx, id, "a", due, later); cerr != nil || !ok {
			t.Errorf("claim: %v %v", ok, cerr)
		}
		if ok, cerr := x.ClaimInvite(ctx, id, "a", due, later); cerr != nil || ok {
			t.Errorf("second claim: %v %v", ok, cerr)
		}
		if serr := x.SetInvite(ctx, id, "a", &due, nil); serr != nil {
			return serr
		}
		r, err := x.Request(ctx, id)
		if err != nil {
			return err
		}
		for _, sg := range r.Signers {
			if sg.Ref == "a" && (sg.InvitedAt == nil || !sg.InvitedAt.Equal(due) || sg.InviteDueAt != nil) {
				t.Errorf("signer a: %+v", sg)
			}
		}
		return nil
	})
}
