// Package mail sends Inkless's own emails (signing codes only).
package mail

import (
	"context"
	"log/slog"
)

type Message struct {
	To      string
	Subject string
	Text    string
}

type Mailer interface {
	Send(ctx context.Context, m Message) error
}

// Log is the development mailer: it writes messages to the log and sends
// nothing. Never use it in production, since codes appear in logs.
type Log struct{ Logger *slog.Logger }

func (l Log) Send(_ context.Context, m Message) error {
	l.Logger.Info("dev mail (not sent)", "to", m.To, "subject", m.Subject, "text", m.Text)
	return nil
}
