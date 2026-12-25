package service

import "github.com/edgar4/inkless/client"

// defaultConsent is the consent version of a request that names none.
func defaultConsent(appSession, fields bool) string {
	switch {
	case appSession && fields:
		return "v4"
	case appSession:
		return "v3"
	case fields:
		return client.FieldConsent
	}
	return "v1"
}

// consentTexts maps version and locale to the exact text shown to signers.
// Published versions must never change; add a new version instead.
var consentTexts = map[string]map[string]string{
	"v3": {
		"en":    "I reviewed the entire document and agree to sign it electronically. Inkless records my consent, verification method and signing session.",
		"pt-PT": "Revi todo o documento e aceito assiná-lo eletronicamente. A Inkless regista o meu consentimento, o método de verificação e a sessão de assinatura.",
	},
	"v4": {
		"en":    "I reviewed the entire document and the signature locations above. I agree to sign electronically and apply my drawing to all my assigned fields and the summary. Inkless records my consent, drawing, verification method and signing session.",
		"pt-PT": "Revi todo o documento e os locais de assinatura acima. Aceito assinar eletronicamente e aplicar o meu desenho a todos os campos atribuídos e ao resumo. A Inkless regista o meu consentimento, o desenho, o método de verificação e a sessão de assinatura.",
	},
	"v2": {
		"en":    "I reviewed the entire document and the signature locations shown above. I agree to sign electronically and apply my drawing to all my assigned fields and the summary. Inkless records my consent, drawing, email code verification and signing session as evidence.",
		"pt-PT": "Revi todo o documento e os locais de assinatura indicados acima. Aceito assinar eletronicamente e aplicar a minha assinatura desenhada a todos os campos que me foram atribuídos e ao resumo. A Inkless regista o meu consentimento, o desenho, a verificação do código por email e a sessão de assinatura como prova.",
	},
	"v1": {
		"en":    "I have reviewed the document shown above in full. I agree to sign it electronically, and I understand that my consent, my email code verification and the details of this signing session are recorded as evidence by Inkless.",
		"pt-PT": "Revi na íntegra o documento apresentado acima. Concordo em assiná-lo eletronicamente e compreendo que o meu consentimento, a verificação do código enviado por email e os detalhes desta sessão de assinatura são registados como prova pela Inkless.",
	},
}

// ConsentText returns the published consent text.
func ConsentText(version, locale string) string { return consentTexts[version][locale] }
