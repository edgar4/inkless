package client

import (
	"encoding/json"
	"fmt"
)

// FieldConsent prevents older servers from silently ignoring placement metadata.
const FieldConsent = "v2"

// SignatureField uses ten-thousandths of the rotated crop box so viewer zoom cannot shift a mark.
type SignatureField struct {
	Signer string `json:"signer"`
	Page   int    `json:"page"`
	X      int    `json:"x"`
	Y      int    `json:"y"`
	Width  int    `json:"width"`
	Height int    `json:"height"`
}

// SetSignatureFields opts into required drawing because an empty mark would leave assigned locations blank.
func (in *CreateSigningRequest) SetSignatureFields(fields []SignatureField) error {
	meta := map[string]json.RawMessage{}
	if len(in.Metadata) > 0 {
		if err := json.Unmarshal(in.Metadata, &meta); err != nil {
			return fmt.Errorf("signature metadata: %w", err)
		}
	}
	if meta == nil {
		meta = map[string]json.RawMessage{}
	}
	raw, err := json.Marshal(fields)
	if err != nil {
		return fmt.Errorf("encode signature fields: %w", err)
	}
	meta["signature_fields"] = raw
	data, err := json.Marshal(meta)
	if err != nil {
		return fmt.Errorf("signature metadata: %w", err)
	}
	in.Metadata, in.ConsentVersion = data, FieldConsent
	if in.Assurance == AssuranceAppSession {
		in.ConsentVersion = "v4"
	}
	return nil
}
