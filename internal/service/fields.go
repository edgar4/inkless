package service

import (
	"context"
	"encoding/json"
	"errors"

	"github.com/edgar4/inkless/client"
	"github.com/edgar4/inkless/internal/seal"
	"github.com/edgar4/inkless/storage"
)

func fieldConsent(version string) bool { return version == client.FieldConsent || version == "v4" }

func signatureFields(version string, metadata json.RawMessage) ([]client.SignatureField, error) {
	if !fieldConsent(version) {
		return nil, nil
	}
	var layout struct {
		Fields []client.SignatureField `json:"signature_fields"`
	}
	if err := json.Unmarshal(metadata, &layout); err != nil || len(layout.Fields) == 0 || len(layout.Fields) > 50 {
		return nil, errf(422, "invalid_request", "field consent requires 1 to 50 signature_fields in metadata")
	}
	return layout.Fields, nil
}

func validateFields(fields []client.SignatureField, refs map[string]bool, pages int) error {
	if len(fields) == 0 {
		return nil
	}
	assigned := map[string]bool{}
	for i, f := range fields {
		if !refs[f.Signer] || f.Page < 1 || f.Page > pages || f.Width < 500 || f.Height < 100 || f.X < 0 || f.Y < 0 || f.X > 10000-f.Width || f.Y > 10000-f.Height {
			return errf(422, "invalid_request", "signature field %d has an invalid signer, page or rectangle", i+1)
		}
		for _, other := range fields[:i] {
			if f.Page == other.Page && f.X < other.X+other.Width && other.X < f.X+f.Width && f.Y < other.Y+other.Height && other.Y < f.Y+f.Height {
				return errf(422, "invalid_request", "signature fields cannot overlap")
			}
		}
		assigned[f.Signer] = true
	}
	if len(assigned) != len(refs) {
		return errf(422, "invalid_request", "place a field for each signer")
	}
	return nil
}

func placements(v *client.SigningRequest, marks map[string][][][]int) ([]seal.Field, error) {
	fields, err := signatureFields(v.ConsentVersion, v.Metadata)
	if err != nil {
		return nil, err
	}
	var out []seal.Field
	for _, f := range fields {
		drawing := marks[f.Signer]
		if len(drawing) == 0 {
			return nil, errors.New("missing signature for assigned field")
		}
		out = append(out, target(f, drawing))
	}
	return out, nil
}

func (s *Service) insertRequest(ctx context.Context, r *storage.Request, refs map[string]bool) error {
	fields, err := signatureFields(r.ConsentVersion, r.Metadata)
	if err != nil {
		return err
	}
	var legacy []byte
	var sum string
	err = s.tx(ctx, func(tx storage.Tx) error {
		doc, lookupErr := tx.Document(ctx, r.DocumentID)
		if errors.Is(lookupErr, storage.ErrNotFound) || (lookupErr == nil && doc.ApplicationID != r.ApplicationID) {
			return errf(422, "invalid_request", "document_id not found")
		}
		if lookupErr != nil {
			return lookupErr
		}
		if len(fields) == 0 {
			return tx.InsertRequest(ctx, r)
		}
		if fieldErr := validateFields(fields, refs, doc.Pages); fieldErr != nil {
			return fieldErr
		}
		sum = doc.SHA256
		legacy, lookupErr = tx.DocumentContent(ctx, doc.ID)
		return lookupErr
	})
	if err != nil || len(fields) == 0 {
		return err
	}
	original, err := s.getBlob(ctx, sum, legacy)
	if err != nil {
		return err
	}
	targets := make([]seal.Field, len(fields))
	for i, f := range fields {
		targets[i] = target(f, nil)
	}
	if seal.Check(ctx, original, targets...) != nil {
		return errf(422, "invalid_request", "cannot place signatures on these pages")
	}
	return s.tx(ctx, func(tx storage.Tx) error { return tx.InsertRequest(ctx, r) })
}

func target(f client.SignatureField, drawing [][][]int) seal.Field {
	return seal.Field{Page: f.Page, X: f.X, Y: f.Y, Width: f.Width, Height: f.Height, Drawing: drawing}
}
