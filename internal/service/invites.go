package service

import (
	"context"
	"crypto/hmac"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/edgar4/inkless/client"
	"github.com/edgar4/inkless/internal/mail"
	"github.com/edgar4/inkless/storage"
)

// InviteMethod is the assertion method Inkless records when a signer opens
// an emailed invitation.
const InviteMethod = "email_invitation"

const inviteRetry = 5 * time.Minute

var b64 = base64.RawURLEncoding

func (s *Service) inviteToken(id, ref string) string {
	return b64.EncodeToString([]byte(id+"\x00"+ref)) + "." + b64.EncodeToString(s.hmac("invite", id, ref))
}

// InviteLink returns the link that invitation emails carry for a signer.
func (s *Service) InviteLink(id, ref string) string {
	return strings.TrimRight(s.cfg.BaseURL, "/") + "/i/" + s.inviteToken(id, ref)
}

func (s *Service) parseInvite(tok string) (id, ref string, err error) {
	body, mac, _ := strings.Cut(tok, ".")
	raw, err1 := b64.DecodeString(body)
	sum, err2 := b64.DecodeString(mac)
	id, ref, ok := strings.Cut(string(raw), "\x00")
	if err1 != nil || err2 != nil || !ok || !hmac.Equal(sum, s.hmac("invite", id, ref)) {
		return "", "", errLinkInvalid
	}
	return id, ref, nil
}

// PeekInvite checks an invitation token without using it and returns the
// application's look and the request's locale.
func (s *Service) PeekInvite(ctx context.Context, tok string) (*Ceremony, error) {
	id, _, err := s.parseInvite(tok)
	if err != nil {
		return nil, err
	}
	var c *Ceremony
	err = s.tx(ctx, func(x storage.Tx) error {
		r, rerr := x.Request(ctx, id)
		if rerr != nil {
			return errLinkInvalid
		}
		a, aerr := x.Application(ctx, r.ApplicationID)
		if aerr != nil {
			return aerr
		}
		b, berr := branding(a)
		if berr != nil {
			return berr
		}
		c = &Ceremony{Branding: *b, Locale: r.Locale}
		return nil
	})
	return c, err
}

// OpenInvite starts a signing session from an invitation token and returns
// the browser secret. The token stays usable until the signer finishes, so
// the email works on more than one device.
func (s *Service) OpenInvite(ctx context.Context, tok, ip, ua string) (string, error) {
	id, ref, err := s.parseInvite(tok)
	if err != nil {
		return "", err
	}
	var email string
	err = s.tx(ctx, func(x storage.Tx) error {
		r, rerr := x.Request(ctx, id)
		if rerr != nil {
			return errLinkInvalid
		}
		if !r.Invite {
			return errLinkInvalid
		}
		for _, sg := range r.Signers {
			if sg.Ref == ref {
				email = sg.Email
			}
		}
		if email == "" {
			return errLinkInvalid
		}
		return nil
	})
	if err != nil {
		return "", err
	}
	a, err := json.Marshal(client.Assertion{Subject: email, Email: email, Method: InviteMethod, AuthenticatedAt: s.now()})
	if err != nil {
		return "", fmt.Errorf("encode assertion: %w", err)
	}
	ses, err := s.createSession(ctx, "", id, ref, a, "")
	if err != nil {
		return "", err
	}
	_, link, _ := strings.Cut(ses.URL, "/s/")
	return s.OpenSession(ctx, link, ip, ua)
}

// SendInvites emails signing links to signers whose invitation is due.
func (s *Service) SendInvites(ctx context.Context) error {
	var due []storage.SignerRef
	err := s.tx(ctx, func(x storage.Tx) error {
		var err error
		due, err = x.DueInvites(ctx, s.now(), 20)
		return err
	})
	if err != nil {
		return err
	}
	var errs []error
	for _, d := range due {
		errs = append(errs, s.sendInvite(ctx, d))
	}
	return errors.Join(errs...)
}

func (s *Service) sendInvite(ctx context.Context, d storage.SignerRef) error {
	var msg mail.Message
	err := s.tx(ctx, func(x storage.Tx) error {
		msg = mail.Message{}
		var sg storage.Signer
		now := s.now()
		ok, err := x.ClaimInvite(ctx, d.RequestID, d.Ref, now, now.Add(inviteRetry))
		if err != nil || !ok {
			return err
		}
		r, err := x.Request(ctx, d.RequestID)
		if err != nil {
			return err
		}
		for _, v := range r.Signers {
			if v.Ref == d.Ref {
				sg = v
			}
		}
		open := r.State == client.StateIssued || r.State == client.StatePartiallySigned
		if !open || !now.Before(r.ExpiresAt) || (sg.State != client.SignerReady && sg.State != client.SignerViewed) {
			return x.SetInvite(ctx, d.RequestID, d.Ref, sg.InvitedAt, nil)
		}
		a, err := x.Application(ctx, r.ApplicationID)
		if err != nil {
			return err
		}
		msg = inviteMessage(sg.Email, a.Name, r.Locale, s.InviteLink(r.ID, sg.Ref), r.ExpiresAt)
		return nil
	})
	if err != nil || msg.To == "" {
		return err
	}
	if err := s.cfg.Mailer.Send(ctx, msg); err != nil {
		return fmt.Errorf("send invitation: %w", err)
	}
	now := s.now()
	return s.tx(ctx, func(x storage.Tx) error { return x.SetInvite(ctx, d.RequestID, d.Ref, &now, nil) })
}

func inviteMessage(to, app, locale, link string, expires time.Time) mail.Message {
	subject := "%s asks you to sign a document"
	body := "%s asks you to sign a document.\n\nOpen this link to read it and decide whether to sign:\n%s\n\nThe link works until %s. To confirm it is you, we will email you a code when you open it.\n\nIf you weren't expecting this, ignore this email."
	date := expires.UTC().Format("2 January 2006")
	if locale == "pt-PT" {
		subject = "%s pede-lhe que assine um documento"
		body = "%s pede-lhe que assine um documento.\n\nAbra esta ligação para o ler e decidir se quer assinar:\n%s\n\nA ligação funciona até %s. Para confirmar que é você, enviamos-lhe um código por email quando a abrir.\n\nSe não estava à espera deste pedido, ignore este email."
		date = expires.UTC().Format("02/01/2006")
	}
	app = strings.Join(strings.Fields(app), " ")
	return mail.Message{To: to, Subject: fmt.Sprintf(subject, app), Text: fmt.Sprintf(body, app, link, date)}
}
