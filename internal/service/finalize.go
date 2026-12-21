package service

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/edgar4/inkless/client"
	"github.com/edgar4/inkless/evidence"
	"github.com/edgar4/inkless/internal/pack"
	"github.com/edgar4/inkless/internal/seal"
	"github.com/edgar4/inkless/storage"
)

// sealLease is how long a claim to seal a request keeps other instances
// from sealing it too.
const sealLease = 2 * time.Minute

// Finalize produces final.pdf (summary page and seal in one incremental
// update) and evidence.zip for a completed request. It is safe to call
// repeatedly and concurrently: one call per sealLease seals, and the first
// stored artifacts win.
func (s *Service) Finalize(ctx context.Context, id string) error {
	if _, busy := s.finalizing.LoadOrStore(id, true); busy {
		return nil
	}
	defer s.finalizing.Delete(id)
	var v *client.SigningRequest
	var appName string
	var original, legacy []byte
	var events []evidence.Event
	err := s.tx(ctx, func(x storage.Tx) error {
		v = nil
		r, err := x.Request(ctx, id)
		if err != nil {
			return err
		}
		if r.State != client.StateCompleted {
			return nil
		}
		now := s.now()
		claimed, err := x.ClaimSeal(ctx, id, now, now.Add(sealLease))
		if err != nil || !claimed {
			return err
		}
		a, err := x.Application(ctx, r.ApplicationID)
		if err != nil {
			return err
		}
		d, err := x.Document(ctx, r.DocumentID)
		if err != nil {
			return err
		}
		if legacy, err = x.DocumentContent(ctx, r.DocumentID); err != nil {
			return err
		}
		stored, err := x.Events(ctx, id)
		if err != nil {
			return err
		}
		events = make([]evidence.Event, len(stored))
		for i, e := range stored {
			if err := json.Unmarshal(e.Raw, &events[i]); err != nil {
				return fmt.Errorf("decode event: %w", err)
			}
		}
		appName, v = a.Name, view(r, d, false)
		return nil
	})
	if err != nil || v == nil {
		return err
	}

	original, err = s.getBlob(ctx, v.Document.SHA256, legacy)
	if err != nil {
		return err
	}
	keys, now := s.cfg.Keys, s.now()
	s.log.Info("key use", "key", "seal", "subject", keys.SealChain[0].Subject.CommonName, "request_id", id)
	lines, drawings, marks := summary(v, appName, events)
	fields, err := placements(v, marks)
	if err != nil {
		return err
	}
	final, err := seal.Seal(ctx, original, seal.Options{
		Signer: keys.Seal, Chain: keys.SealChain, TSAURL: s.cfg.TSAURL, At: now,
		Locale: v.Locale, Summary: lines, Drawings: drawings, Fields: fields,
	})
	if err != nil {
		return fmt.Errorf("seal: %w", err)
	}
	ev := &evidence.Evidence{
		Format:      evidence.Format,
		CreatedAt:   now,
		Application: evidence.Application{Name: appName},
		Request:     evidence.Request{ID: v.ID, ExternalRef: v.ExternalRef, Routing: v.Routing, Assurance: v.Assurance, ExpiresAt: v.ExpiresAt},
		Document: evidence.Document{
			SHA256: v.Document.SHA256, Size: v.Document.Size, Pages: v.Document.Pages,
			OriginalRevisionLength: int64(len(original)),
			FinalSHA256:            evidence.SHA256Hex(final), FinalSize: int64(len(final)),
		},
		Consent: evidence.Consent{Version: v.ConsentVersion, Text: ConsentText(v.ConsentVersion, v.Locale)},
		Events:  events,
	}
	for _, sg := range v.Signers {
		ev.Signers = append(ev.Signers, evidence.Signer{Ref: sg.Ref, Name: sg.Name, Email: sg.Email, Order: sg.Order})
	}
	evJSON, err := evidence.Canonical(ev)
	if err != nil {
		return err
	}
	s.log.Info("key use", "key", "evidence", "kid", keys.EvidenceKID, "request_id", id)
	zip, err := pack.Assemble(ctx, id, evJSON, pack.Input{
		Original: original, Final: final, SealChain: keys.SealChain, KeyList: keys.KeyList,
		Signer: keys.Evidence, KeyID: keys.EvidenceKID, Timestamper: s.tsa,
	})
	if err != nil {
		return fmt.Errorf("evidence: %w", err)
	}
	finalSum, err := s.putBlob(ctx, final)
	if err != nil {
		return err
	}
	zipSum, err := s.putBlob(ctx, zip)
	if err != nil {
		return err
	}
	err = s.tx(ctx, func(x storage.Tx) error {
		return x.InsertArtifacts(ctx, storage.Artifacts{RequestID: id, FinalPDFSHA256: finalSum, EvidenceSHA256: zipSum, CreatedAt: now})
	})
	if errors.Is(err, storage.ErrNotFound) {
		return nil
	}
	return err
}
