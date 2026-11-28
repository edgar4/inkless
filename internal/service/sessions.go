package service

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/edgar4/inkless/client"
	"github.com/edgar4/inkless/evidence"
	"github.com/edgar4/inkless/internal/mail"
	"github.com/edgar4/inkless/storage"
)

var (
	errLinkInvalid    = errf(410, "link_invalid", "this signing link was already used or has expired")
	errSessionInvalid = errf(403, "session_invalid", "no valid signing session")
	errSessionExpired = errf(410, "session_expired", "this signing session has expired")
)

// CreateSession returns a one-use link for an authenticated signer.
func (s *Service) CreateSession(ctx context.Context, app, id, ref string, assertion json.RawMessage, returnURL string) (*client.Session, error) {
	var a client.Assertion
	if err := json.Unmarshal(assertion, &a); err != nil || a.Subject == "" || a.Email == "" || a.Method == "" || a.AuthenticatedAt.IsZero() {
		return nil, errf(422, "invalid_request", "assertion needs subject, email, method and authenticated_at")
	}
	if a.AuthenticatedAt.After(s.now().Add(5 * time.Minute)) {
		return nil, errf(422, "invalid_request", "assertion authenticated_at is in the future")
	}
	u, err := url.Parse(returnURL)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" || u.Fragment != "" || u.User != nil {
		return nil, errf(422, "return_url_not_allowed", "return_url must be an absolute http(s) URL without fragment")
	}
	compact, err := json.Marshal(assertion)
	if err != nil {
		return nil, err
	}
	tok := token()
	out := &client.Session{}
	err = s.withRequest(ctx, app, id, func(t *rtx) error {
		if !slices.Contains(t.app.AllowedOrigins, u.Scheme+"://"+u.Host) {
			return errf(422, "return_url_not_allowed", "return_url origin is not allowed for this application")
		}
		if !t.open() {
			return errRequestClosed
		}
		if !t.now.Before(t.r.ExpiresAt) {
			return errExpired
		}
		sg := t.signer(ref)
		if sg == nil {
			return errNotFound
		}
		if sg.State != client.SignerReady && sg.State != client.SignerViewed {
			return errf(409, "signer_not_ready", "signer is %s", sg.State)
		}
		if !strings.EqualFold(strings.TrimSpace(a.Email), sg.Email) {
			return errf(422, "assertion_email_mismatch", "assertion email does not match the signer's email")
		}
		out.URL = strings.TrimRight(s.cfg.BaseURL, "/") + "/s/" + tok
		out.ExpiresAt = t.now.Add(LinkTTL)
		return t.x.InsertSession(ctx, &storage.Session{
			ID: newID("ses"), TokenHash: sha(tok), RequestID: id, SignerRef: ref, Assertion: compact,
			ReturnURL: returnURL, Nonce: token(), CreatedAt: t.now, LinkExpiresAt: out.ExpiresAt,
		})
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// OpenSession consumes a session link and returns the browser secret that
// carries the ceremony from here on.
func (s *Service) OpenSession(ctx context.Context, tok, ip, ua string) (string, error) {
	secret := token()
	err := s.tx(ctx, func(x storage.Tx) error {
		ss, err := x.SessionByToken(ctx, sha(tok))
		if errors.Is(err, storage.ErrNotFound) {
			return errLinkInvalid
		}
		if err != nil {
			return err
		}
		now := s.now()
		if ss.OpenedAt != nil || !now.Before(ss.LinkExpiresAt) {
			return errLinkInvalid
		}
		exp := now.Add(CeremonyTTL)
		ss.OpenedAt, ss.BrowserHash, ss.CeremonyExpiresAt, ss.IP, ss.UserAgent = &now, sha(secret), &exp, ip, ua
		return x.UpdateSession(ctx, ss)
	})
	if err != nil {
		return "", err
	}
	return secret, nil
}

func (s *Service) session(ctx context.Context, x storage.Tx, secret string) (*storage.Session, error) {
	if secret == "" {
		return nil, errSessionInvalid
	}
	ss, err := x.SessionByBrowser(ctx, sha(secret))
	if errors.Is(err, storage.ErrNotFound) || (err == nil && ss.CeremonyExpiresAt == nil) {
		return nil, errSessionInvalid
	}
	return ss, err
}

func latestChallenge(ctx context.Context, x storage.Tx, sessionID string) (*storage.Challenge, error) {
	c, err := x.LatestChallenge(ctx, sessionID)
	if errors.Is(err, storage.ErrNotFound) {
		return nil, nil
	}
	return c, err
}

// Ceremony is what the signing pages render.
type Ceremony struct {
	Nonce          string
	AppName        string
	BrandColor     string
	Locale         string
	SignerName     string
	MaskedEmail    string
	RequestID      string
	SignerState    string
	Outcome        string
	ReturnURL      string
	Challenge      string // none, pending, passed, locked, expired
	CodeSendsLeft  int
	AttemptsLeft   int
	DocumentSHA256 string
	Pages          int
	ConsentVersion string
	ConsentText    string
	// Open is true when the signer may act now.
	Open bool
	// Closed explains why the signer cannot act, if Open is false.
	Closed string
}

func (s *Service) Ceremony(ctx context.Context, secret string) (*Ceremony, error) {
	var c *Ceremony
	err := s.tx(ctx, func(x storage.Tx) error {
		ss, err := s.session(ctx, x, secret)
		if err != nil {
			return err
		}
		r, err := x.Request(ctx, ss.RequestID)
		if err != nil {
			return err
		}
		d, err := x.Document(ctx, r.DocumentID)
		if err != nil {
			return err
		}
		a, err := x.Application(ctx, r.ApplicationID)
		if err != nil {
			return err
		}
		c = &Ceremony{
			Nonce: ss.Nonce, AppName: a.Name, BrandColor: a.BrandColor, Locale: r.Locale, RequestID: r.ID, Outcome: ss.Outcome,
			CodeSendsLeft: CodeSends - ss.CodeSends, DocumentSHA256: d.SHA256, Pages: d.Pages,
			ConsentVersion: r.ConsentVersion, ConsentText: ConsentText(r.ConsentVersion, r.Locale),
		}
		var sg storage.Signer
		for _, x := range r.Signers {
			if x.Ref == ss.SignerRef {
				sg = x
			}
		}
		c.SignerName, c.SignerState, c.MaskedEmail = sg.Name, sg.State, maskEmail(sg.Email)
		if ss.Outcome != "" {
			c.ReturnURL = returnWith(ss.ReturnURL, r.ID, ss.Outcome)
			return nil
		}
		now := s.now()
		switch {
		case !now.Before(*ss.CeremonyExpiresAt):
			c.Closed = "session_expired"
		case r.State != client.StateIssued && r.State != client.StatePartiallySigned:
			c.Closed = "request_" + r.State
		case !now.Before(r.ExpiresAt):
			c.Closed = "request_expired"
		case sg.State == client.SignerWaiting:
			c.Closed = "not_your_turn"
		case sg.State != client.SignerReady && sg.State != client.SignerViewed:
			c.Closed = "signer_" + sg.State
		default:
			c.Open = true
		}
		ch, err := latestChallenge(ctx, x, ss.ID)
		if err != nil {
			return err
		}
		switch {
		case ch == nil:
			c.Challenge = "none"
		case ch.PassedAt != nil && ch.UsedAt == nil:
			c.Challenge = "passed"
		case ch.Attempts >= CodeAttempts:
			c.Challenge = "locked"
		case !now.Before(ch.ExpiresAt):
			c.Challenge = "expired"
		default:
			c.Challenge, c.AttemptsLeft = "pending", CodeAttempts-ch.Attempts
		}
		return nil
	})
	return c, err
}

// SendCode emails a new 6-digit code to the signer's own address.
func (s *Service) SendCode(ctx context.Context, secret string) error {
	var msg mail.Message
	err := s.tx(ctx, func(x storage.Tx) error {
		msg = mail.Message{}
		ss, err := s.session(ctx, x, secret)
		if err != nil {
			return err
		}
		r, err := s.usable(ctx, x, ss)
		if err != nil {
			return err
		}
		if ch, err := latestChallenge(ctx, x, ss.ID); err != nil {
			return err
		} else if ch != nil && ch.PassedAt != nil && ch.UsedAt == nil {
			return nil
		}
		if ss.CodeSends >= CodeSends {
			return errf(429, "too_many_codes", "no more codes can be sent in this session")
		}
		n, err := rand.Int(rand.Reader, big.NewInt(1_000_000))
		if err != nil {
			return err
		}
		code, chID, now := fmt.Sprintf("%06d", n), newID("chl"), s.now()
		ss.CodeSends++
		if err := x.UpdateSession(ctx, ss); err != nil {
			return err
		}
		if err := x.InsertChallenge(ctx, &storage.Challenge{ID: chID, SessionID: ss.ID, CodeHash: s.hmac("code", chID, code), CreatedAt: now, ExpiresAt: now.Add(CodeTTL)}); err != nil {
			return err
		}
		a, err := x.Application(ctx, r.ApplicationID)
		if err != nil {
			return err
		}
		for _, sg := range r.Signers {
			if sg.Ref == ss.SignerRef {
				msg = codeMessage(sg.Email, a.Name, r.Locale, code)
			}
		}
		return nil
	})
	if err != nil || msg.To == "" {
		return err
	}
	return s.cfg.Mailer.Send(ctx, msg)
}

// VerifyCode checks a code. Each attempt counts, even a wrong one.
func (s *Service) VerifyCode(ctx context.Context, secret, code string) error {
	var result error
	err := s.tx(ctx, func(x storage.Tx) error {
		result = nil
		ss, err := s.session(ctx, x, secret)
		if err != nil {
			return err
		}
		if _, err := s.usable(ctx, x, ss); err != nil {
			return err
		}
		now := s.now()
		ch, err := latestChallenge(ctx, x, ss.ID)
		switch {
		case err != nil:
			return err
		case ch == nil:
			return errf(409, "no_code", "request a code first")
		case ch.PassedAt != nil:
			return nil
		case ch.Attempts >= CodeAttempts:
			return errf(429, "code_locked", "too many wrong codes; request a new code")
		case !now.Before(ch.ExpiresAt):
			return errf(410, "code_expired", "the code has expired; request a new code")
		}
		ch.Attempts++
		if hmac.Equal(ch.CodeHash, s.hmac("code", ch.ID, strings.TrimSpace(code))) {
			ch.PassedAt = &now
		} else {
			result = errf(422, "code_incorrect", "the code is incorrect")
		}
		return x.UpdateChallenge(ctx, ch)
	})
	if err != nil {
		return err
	}
	return result
}

// usable checks that the session may still act and returns its request.
func (s *Service) usable(ctx context.Context, x storage.Tx, ss *storage.Session) (*storage.Request, error) {
	if ss.Outcome != "" {
		return nil, errf(409, "session_finished", "this session is finished")
	}
	now := s.now()
	if !now.Before(*ss.CeremonyExpiresAt) {
		return nil, errSessionExpired
	}
	r, err := x.Request(ctx, ss.RequestID)
	if err != nil {
		return nil, err
	}
	if r.State != client.StateIssued && r.State != client.StatePartiallySigned {
		return nil, errRequestClosed
	}
	if !now.Before(r.ExpiresAt) {
		return nil, errExpired
	}
	for _, sg := range r.Signers {
		if sg.Ref == ss.SignerRef && sg.State != client.SignerReady && sg.State != client.SignerViewed {
			return nil, errf(409, "signer_not_ready", "signer is %s", sg.State)
		}
	}
	return r, nil
}

// passed returns the session's passed, unused challenge.
func passed(ctx context.Context, x storage.Tx, ss *storage.Session) (*storage.Challenge, error) {
	ch, err := latestChallenge(ctx, x, ss.ID)
	if err != nil {
		return nil, err
	}
	if ch == nil || ch.PassedAt == nil || ch.UsedAt != nil {
		return nil, errf(409, "challenge_required", "verify the email code first")
	}
	return ch, nil
}

// Document returns the exact stored PDF for review after the code passed.
func (s *Service) Document(ctx context.Context, secret string) ([]byte, error) {
	var b []byte
	err := s.tx(ctx, func(x storage.Tx) error {
		ss, err := s.session(ctx, x, secret)
		if err != nil {
			return err
		}
		r, err := s.usable(ctx, x, ss)
		if err != nil {
			return err
		}
		if _, err := passed(ctx, x, ss); err != nil {
			return err
		}
		b, err = x.DocumentContent(ctx, r.DocumentID)
		return err
	})
	return b, err
}

// MarkViewed records signer.viewed the first time the review is shown.
func (s *Service) MarkViewed(ctx context.Context, secret, ip, ua string) error {
	return s.tx(ctx, func(x storage.Tx) error {
		ss, err := s.session(ctx, x, secret)
		if err != nil {
			return err
		}
		if _, err := passed(ctx, x, ss); err != nil {
			return err
		}
		t, err := s.load(ctx, x, "", ss.RequestID)
		if err != nil {
			return err
		}
		sg := t.signer(ss.SignerRef)
		if !t.open() || !t.now.Before(t.r.ExpiresAt) || sg.State != client.SignerReady {
			return nil
		}
		sg.State = client.SignerViewed
		if err := t.event(client.EventSignerViewed, sg.Ref, map[string]string{"ip": ip, "user_agent": ua}); err != nil {
			return err
		}
		return t.finish()
	})
}

type Submission struct {
	Nonce          string
	Decline        bool
	Consent        bool
	DocumentSHA256 string
	Reason         string
	IP             string
	UserAgent      string
}

// Submit signs or declines in one transaction that rechecks every
// precondition and writes the session, the challenge and the request only
// if none of them changed since they were read. A retry with the same
// session returns the first outcome.
func (s *Service) Submit(ctx context.Context, secret string, sub Submission) (string, error) {
	var redirect, completed string
	err := s.tx(ctx, func(x storage.Tx) error {
		redirect, completed = "", ""
		ss, err := s.session(ctx, x, secret)
		if err != nil {
			return err
		}
		if !hmac.Equal([]byte(sub.Nonce), []byte(ss.Nonce)) {
			return errf(403, "bad_nonce", "the form does not belong to this session")
		}
		if ss.Outcome != "" {
			redirect = returnWith(ss.ReturnURL, ss.RequestID, ss.Outcome)
			return nil
		}
		t, err := s.load(ctx, x, "", ss.RequestID)
		if err != nil {
			return err
		}
		switch {
		case !t.now.Before(*ss.CeremonyExpiresAt):
			return errSessionExpired
		case !t.open():
			return errRequestClosed
		case !t.now.Before(t.r.ExpiresAt):
			return errExpired
		}
		sg := t.signer(ss.SignerRef)
		if sg.State == client.SignerWaiting {
			return errf(409, "not_your_turn", "an earlier signer has not signed yet")
		}
		if sg.State != client.SignerReady && sg.State != client.SignerViewed {
			return errf(409, "signer_not_ready", "signer is %s", sg.State)
		}
		ch, err := passed(ctx, x, ss)
		if err != nil {
			return err
		}
		d, err := x.Document(ctx, t.r.DocumentID)
		if err != nil {
			return err
		}
		if sub.DocumentSHA256 != d.SHA256 {
			return errf(409, "document_mismatch", "the reviewed document is not the stored document")
		}
		data := evidence.SignedData{
			DocumentSHA256: d.SHA256,
			Consent:        evidence.ConsentRecord{Version: t.r.ConsentVersion, Accepted: sub.Consent},
			Challenge:      evidence.Challenge{Method: evidence.ChallengeEmail, Result: evidence.ChallengePassed, Attempts: ch.Attempts},
			Assertion:      ss.Assertion,
			IP:             sub.IP,
			UserAgent:      sub.UserAgent,
		}
		outcome := "signed"
		if sub.Decline {
			if len(sub.Reason) > 1000 {
				return errf(422, "invalid_request", "reason is longer than 1000 characters")
			}
			outcome = "declined"
			sg.State, sg.DeclinedAt, sg.DeclineReason = client.SignerDeclined, &t.now, sub.Reason
			if err := t.event(client.EventSignerDeclined, sg.Ref, struct {
				evidence.SignedData
				Reason string `json:"reason"`
			}{data, sub.Reason}); err != nil {
				return err
			}
			if err := t.end(client.StateDeclined, client.EventRequestDeclined, nil); err != nil {
				return err
			}
		} else {
			if !sub.Consent {
				return errf(422, "consent_required", "consent is required to sign")
			}
			sg.State, sg.SignedAt = client.SignerSigned, &t.now
			if err := t.event(client.EventSignerSigned, sg.Ref, data); err != nil {
				return err
			}
			if t.allSigned() {
				t.r.State, t.r.EndedAt = client.StateCompleted, &t.now
				completed = t.r.ID
				if err := t.event(client.EventRequestCompleted, "", nil); err != nil {
					return err
				}
			} else {
				t.r.State = client.StatePartiallySigned
				if err := t.readyNext(); err != nil {
					return err
				}
			}
		}
		ss.Outcome, ss.OutcomeAt = outcome, &t.now
		if err := x.UpdateSession(ctx, ss); err != nil {
			return err
		}
		ch.UsedAt = &t.now
		if err := x.UpdateChallenge(ctx, ch); err != nil {
			return err
		}
		redirect = returnWith(ss.ReturnURL, ss.RequestID, outcome)
		return t.finish()
	})
	if err != nil {
		return "", err
	}
	if completed != "" {
		if err := s.Finalize(ctx, completed); err != nil {
			s.log.Error("finalize failed; the worker will retry", "request_id", completed, "err", err)
		}
	}
	return redirect, nil
}

func (t *rtx) allSigned() bool {
	for _, sg := range t.r.Signers {
		if sg.State != client.SignerSigned {
			return false
		}
	}
	return true
}

func returnWith(raw, requestID, outcome string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	q := u.Query()
	q.Set("request_id", requestID)
	q.Set("outcome", outcome)
	u.RawQuery = q.Encode()
	return u.String()
}

func maskEmail(e string) string {
	local, domain, ok := strings.Cut(e, "@")
	if !ok || local == "" {
		return "***"
	}
	return local[:1] + "***@" + domain
}

func codeMessage(to, app, locale, code string) mail.Message {
	if locale == "pt-PT" {
		return mail.Message{
			To: to, Subject: "O seu código de assinatura",
			Text: fmt.Sprintf("O seu código para assinar um documento de %s é %s. É válido durante 10 minutos. Se não estava à espera deste email, ignore-o.", app, code),
		}
	}
	return mail.Message{
		To: to, Subject: "Your signing code",
		Text: fmt.Sprintf("Your code to sign a document from %s is %s. It is valid for 10 minutes. If you did not expect this email, ignore it.", app, code),
	}
}
