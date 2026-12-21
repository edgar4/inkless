package service

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/edgar4/inkless/client"
	"github.com/edgar4/inkless/evidence"
)

func summary(v *client.SigningRequest, appName string, events []evidence.Event) (lines []string, drawings map[int][][][]int, bySigner map[string][][][]int) {
	drawings = map[int][][][]int{}
	bySigner = map[string][][][]int{}
	date := "2 January 2006 at 15:04:05 UTC"
	title := "Signing summary"
	header := "Sent by %s\nSigning finished on %s."
	consent := "Everyone listed below agreed to sign electronically (consent version %s)."
	signed := "%d. %s <%s>\nSigned on %s.\n%s"
	entry := "%s\nSign-in method reported by %s: %s"
	email := "The signer confirmed their email address with a one-time code."
	login := "Inkless used the signer's verified login to the app."
	seal := "Inkless sealed this PDF so you can check for changes. The seal belongs to Inkless. It is separate from each person's signature.\n\nThe file evidence.zip shows what each person agreed to and how they signed. You can check it offline by running this in a terminal.\ninkless verify evidence.zip"
	reference := "Request ID: %s\nPages in the original document: %d\nOriginal document fingerprint (SHA-256):\n%s"
	if v.Locale == "pt-PT" {
		date = "02/01/2006 às 15:04:05 UTC"
		title = "Resumo das assinaturas"
		header = "Enviado por %s\nProcesso concluído em %s."
		consent = "Todas as pessoas abaixo aceitaram assinar eletronicamente (versão %s do consentimento)."
		signed = "%d. %s <%s>\nAssinou em %s.\n%s"
		entry = "%s\nMétodo de acesso indicado por %s: %s"
		email = "A pessoa confirmou o email com um código de utilização única."
		login = "A Inkless usou a sessão que a aplicação já tinha verificado."
		seal = "A Inkless aplicou um selo a este PDF para que possa verificar se houve alterações. O selo pertence à Inkless e não às pessoas que assinaram.\n\nConsulte o ficheiro evidence.zip para saber o que cada pessoa aceitou e como assinou. Para o verificar sem ligação à Internet, escreva esta linha no terminal.\ninkless verify evidence.zip"
		reference = "Referência do pedido: %s\nPáginas do documento original: %d\nImpressão digital do documento original (SHA-256):\n%s"
	}
	utc := func(t time.Time) string { return t.UTC().Format(date) }
	clean := func(s string) string { return strings.Join(strings.Fields(s), " ") }
	appName = clean(appName)
	records := map[string]string{}
	for _, e := range events {
		if e.Type != client.EventSignerSigned {
			continue
		}
		var d evidence.SignedData
		var a client.Assertion
		if json.Unmarshal(e.Data, &d) != nil || json.Unmarshal(d.Assertion, &a) != nil {
			continue
		}
		verification := email
		if d.Challenge.Method == client.AssuranceAppSession {
			verification = login
		}
		records[e.Signer] = fmt.Sprintf(entry, verification, appName, clean(a.Method))
		if validDrawing(d.Drawing) {
			bySigner[e.Signer] = d.Drawing
		}
	}
	lines = []string{title, fmt.Sprintf(header, appName, utc(*v.EndedAt)), fmt.Sprintf(consent, v.ConsentVersion)}
	for _, sg := range v.Signers {
		lines = append(lines, "")
		drawings[len(lines)] = bySigner[sg.Ref]
		lines = append(lines, fmt.Sprintf(signed, sg.Order, clean(sg.Name), clean(sg.Email), utc(*sg.SignedAt), records[sg.Ref]))
	}
	return append(lines, "", seal, "", fmt.Sprintf(reference, v.ID, v.Document.Pages, v.Document.SHA256)), drawings, bySigner
}
