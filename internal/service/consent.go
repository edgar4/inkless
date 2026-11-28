package service

// CurrentConsent is the default consent text version.
const CurrentConsent = "v1"

// consentTexts maps version and locale to the exact text shown to signers.
// Published versions must never change; add a new version instead.
var consentTexts = map[string]map[string]string{
	"v1": {
		"en":    "I have reviewed the document shown above in full. I agree to sign it electronically, and I understand that my consent, my email code verification and the details of this signing session are recorded as evidence by Inkless.",
		"pt-PT": "Revi na íntegra o documento apresentado acima. Concordo em assiná-lo eletronicamente e compreendo que o meu consentimento, a verificação do código enviado por email e os detalhes desta sessão de assinatura são registados como prova pela Inkless.",
	},
}

// ConsentText returns the published consent text.
func ConsentText(version, locale string) string { return consentTexts[version][locale] }
