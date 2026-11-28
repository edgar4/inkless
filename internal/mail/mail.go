// Package mail sends Inkless's own emails (signing codes only).
package mail

import (
	"context"
	"log/slog"
	"regexp"
	"strings"
)

// Message is one plain-text email.
type Message struct {
	// To is the recipient address.
	To string
	// Subject is the unencoded subject line.
	Subject string
	// Text is the UTF-8 body.
	Text string
}

// Mailer delivers a Message.
type Mailer interface {
	Send(ctx context.Context, m Message) error
}

// Log is the development mailer: it logs a masked recipient and the
// six-digit code found in the message, and sends nothing. Never use it in
// production, since codes appear in logs.
type Log struct{ Logger *slog.Logger }

var codeRE = regexp.MustCompile(`\b\d{6}\b`)

// Send logs the code in m instead of delivering it.
func (l Log) Send(_ context.Context, m Message) error {
	l.Logger.Info("dev mail (not sent)", "to", mask(m.To), "code", codeRE.FindString(m.Text))
	return nil
}

func mask(addr string) string {
	at := strings.LastIndex(addr, "@")
	if at < 1 {
		return "***"
	}
	return addr[:1] + "***" + addr[at:]
}
