package client

// FieldConsent is the consent version for email_code requests with signature
// fields; app_session requests use "v4".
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
