package service

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"encoding/hex"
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
	if returnURL == "" {
		return nil, errf(422, "return_url_not_allowed", "return_url must be an absolute http(s) URL without fragment")
	}
	var a client.Assertion
	if json.Unmarshal(assertion, &a) == nil && strings.EqualFold(strings.TrimSpace(a.Method), InviteMethod) {
		return nil, errf(422, "invalid_request", "assertion method %q is reserved for emailed invitations", InviteMethod)
	}
	return s.createSession(ctx, app, id, ref, assertion, returnURL)
}

// createSession is CreateSession; an empty returnURL leaves the signer on
// the finished page.
func (s *Service) createSession(ctx context.Context, app, id, ref string, assertion json.RawMessage, returnURL string) (*client.Session, error) {
	var a client.Assertion
	if err := json.Unmarshal(assertion, &a); err != nil || a.Subject == "" || a.Email == "" || a.Method == "" || a.AuthenticatedAt.IsZero() {
		return nil, errf(422, "invalid_request", "assertion needs subject, email, method and authenticated_at")
	}
	if a.AuthenticatedAt.After(s.now().Add(5 * time.Minute)) {
		return nil, errf(422, "invalid_request", "assertion authenticated_at is in the future")
	}
	u, err := url.Parse(returnURL)
	if returnURL != "" && (err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" || u.Fragment != "" || u.User != nil) {
		return nil, errf(422, "return_url_not_allowed", "return_url must be an absolute http(s) URL without fragment")
	}
	compact, err := json.Marshal(assertion)
	if err != nil {
		return nil, fmt.Errorf("encode assertion: %w", err)
	}
	tok := token()
	out := &client.Session{}
	err = s.withRequest(ctx, app, id, func(t *rtx) error {
		if returnURL != "" && !slices.Contains(t.app.AllowedOrigins, u.Scheme+"://"+u.Host) {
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
		lim, lerr := loadLimits(ctx, t.x, id, ref, t.now)
		if lerr != nil {
			return lerr
		}
		if lim.Fails >= maxSignerFails {
			return errSignerLocked
		}
		if lim.Sessions >= maxSignerSessions {
			return errf(429, "too_many_sessions", "no more signing sessions can be created for this signer")
		}
		out.URL = strings.TrimRight(s.cfg.BaseURL, "/") + "/s/" + tok
		out.ExpiresAt = t.now.Add(LinkTTL)
		if t.r.Assurance == client.AssuranceAppSession {
			out.URL = strings.TrimRight(s.cfg.BaseURL, "/") + "/handoff#" + tok + "." + s.LinkNonce(tok)
			out.ExpiresAt = t.now.Add(2 * time.Minute)
		}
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

// LinkNonce returns the form nonce that protects consuming the link token
// tok.
func (s *Service) LinkNonce(tok string) string { return hex.EncodeToString(s.hmac("link", tok)) }

// PeekLink reports whether the link token tok can still be opened, without
// consuming it, and returns the application's look and the request's locale.
func (s *Service) PeekLink(ctx context.Context, tok string) (*Ceremony, error) {
	var c *Ceremony
	err := s.tx(ctx, func(x storage.Tx) error {
		ss, err := x.SessionByToken(ctx, sha(tok))
		if errors.Is(err, storage.ErrNotFound) {
			return errLinkInvalid
		}
		if err != nil {
			return err
		}
		if ss.OpenedAt != nil || !s.now().Before(ss.LinkExpiresAt) {
			return errLinkInvalid
		}
		r, err := x.Request(ctx, ss.RequestID)
		if err != nil {
			return err
		}
		a, err := x.Application(ctx, r.ApplicationID)
		if err != nil {
			return err
		}
		b, err := branding(a)
		if err != nil {
			return err
		}
		c = &Ceremony{Branding: *b, Locale: r.Locale}
		return nil
	})
	return c, err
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
		r, err := x.Request(ctx, ss.RequestID)
		if err != nil {
			return err
		}
		lim, err := loadLimits(ctx, x, r.ID, ss.SignerRef, now)
		if err != nil {
			return err
		}
		if lim.Sessions >= maxSignerSessions {
			return errLinkInvalid
		}
		lim.Sessions++
		if err := saveLimits(ctx, x, r, ss.SignerRef, lim); err != nil {
			return err
		}
		exp := now.Add(CeremonyTTL)
		ss.OpenedAt, ss.BrowserHash, ss.CeremonyExpiresAt, ss.IP, ss.UserAgent = &now, sha(secret), &exp, ip, ua
		if until, _ := appProof(r, ss); !until.IsZero() && until.Before(exp) {
			ss.CeremonyExpiresAt = &until
		}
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
	Fields []client.SignatureField
	Nonce  string
	Branding
	Locale      string
	SignerName  string
	MaskedEmail string
	RequestID   string
	SignerState string
	// Outcome is "signed" or "declined" once the session is finished.
	Outcome string
	// ReturnURL is where to send the signer after the outcome.
	ReturnURL string
	// Challenge is none, pending, passed, locked or expired.
	Challenge      string
	CodeSendsLeft  int
	AttemptsLeft   int
	DocumentSHA256 string
	Pages          int
	AppReview      bool
	ConsentVersion string
	ConsentText    string
	// Open is true when the signer may act now.
	Open bool
	// Closed explains why the signer cannot act, if Open is false.
	Closed string
}

// Ceremony loads what the signing pages render for the browser secret.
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
		b, err := branding(a)
		if err != nil {
			return err
		}
		c = &Ceremony{
			Nonce: ss.Nonce, Branding: *b, Locale: r.Locale, RequestID: r.ID, Outcome: ss.Outcome,
			DocumentSHA256: d.SHA256, Pages: d.Pages,
			ConsentVersion: r.ConsentVersion, ConsentText: ConsentText(r.ConsentVersion, r.Locale),
		}
		fields, err := signatureFields(r.ConsentVersion, r.Metadata)
		if err != nil {
			return err
		}
		for _, f := range fields {
			if f.Signer == ss.SignerRef {
				c.Fields = append(c.Fields, f)
			}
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
		lim, err := loadLimits(ctx, x, r.ID, ss.SignerRef, s.now())
		if err != nil {
			return err
		}
		c.CodeSendsLeft = min(CodeSends-ss.CodeSends, maxSignerSends-lim.Sends)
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
		case lim.Fails >= maxSignerFails:
			c.Closed = "signer_locked"
		default:
			c.Open = true
		}
		until, reviewed := appProof(r, ss)
		c.AppReview = reviewed || sg.State == client.SignerViewed
		if !until.IsZero() {
			c.Challenge = "passed"
			return nil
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
	var chID string
	err := s.tx(ctx, func(x storage.Tx) error {
		msg, chID = mail.Message{}, ""
		ss, err := s.session(ctx, x, secret)
		if err != nil {
			return err
		}
		r, err := s.usable(ctx, x, ss)
		if err != nil {
			return err
		}
		if until, _ := appProof(r, ss); !until.IsZero() {
			return nil
		}
		ch, err := latestChallenge(ctx, x, ss.ID)
		if err != nil {
			return err
		}
		if ch != nil && ch.PassedAt != nil && ch.UsedAt == nil {
			return nil
		}
		lim, err := loadLimits(ctx, x, r.ID, ss.SignerRef, s.now())
		if err != nil {
			return err
		}
		if ss.CodeSends >= CodeSends || lim.Sends >= maxSignerSends {
			return errf(429, "too_many_codes", "no more codes can be sent in this session")
		}
		n, err := rand.Int(rand.Reader, big.NewInt(1_000_000))
		if err != nil {
			return fmt.Errorf("generate code: %w", err)
		}
		code, now := fmt.Sprintf("%06d", n), s.now()
		chID = newID("chl")
		ss.CodeSends++
		if uerr := x.UpdateSession(ctx, ss); uerr != nil {
			return uerr
		}
		if ierr := x.InsertChallenge(ctx, &storage.Challenge{ID: chID, SessionID: ss.ID, CodeHash: s.hmac("code", chID, code), CreatedAt: now, ExpiresAt: now.Add(CodeTTL)}); ierr != nil {
			return ierr
		}
		lim.Sends++
		if serr := saveLimits(ctx, x, r, ss.SignerRef, lim); serr != nil {
			return serr
		}
		a, err := x.Application(ctx, r.ApplicationID)
		if err != nil {
			return err
		}
		for i := range r.Signers {
			if sg := &r.Signers[i]; sg.Ref == ss.SignerRef {
				msg = codeMessage(sg.Email, a.Name, r.Locale, code)
			}
		}
		return nil
	})
	if err != nil || msg.To == "" {
		return err
	}
	if err := s.cfg.Mailer.Send(ctx, msg); err != nil {
		if uerr := s.refundCode(ctx, secret, chID); uerr != nil {
			s.log.ErrorContext(ctx, "refund code failed", "request_id", RequestID(ctx), "err", uerr)
		}
		return fmt.Errorf("send code email: %w", err)
	}
	return nil
}

// refundCode gives back the send that a failed email consumed and
// invalidates its code.
func (s *Service) refundCode(ctx context.Context, secret, chID string) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), idempotencyEndTimeout)
	defer cancel()
	return s.tx(ctx, func(x storage.Tx) error {
		ss, err := s.session(ctx, x, secret)
		if err != nil {
			return err
		}
		r, err := x.Request(ctx, ss.RequestID)
		if err != nil {
			return err
		}
		lim, err := loadLimits(ctx, x, r.ID, ss.SignerRef, s.now())
		if err != nil {
			return err
		}
		ss.CodeSends = max(ss.CodeSends-1, 0)
		lim.Sends = max(lim.Sends-1, 0)
		if uerr := x.UpdateSession(ctx, ss); uerr != nil {
			return uerr
		}
		ch, err := latestChallenge(ctx, x, ss.ID)
		if err != nil {
			return err
		}
		if ch != nil && ch.ID == chID {
			ch.ExpiresAt = s.now()
			if uerr := x.UpdateChallenge(ctx, ch); uerr != nil {
				return uerr
			}
		}
		return saveLimits(ctx, x, r, ss.SignerRef, lim)
	})
}

// VerifyCode checks a code. Each attempt counts, even a wrong one, and a
// signer who fails too often across all their sessions is locked.
func (s *Service) VerifyCode(ctx context.Context, secret, code string) error {
	var result error
	err := s.tx(ctx, func(x storage.Tx) error {
		result = nil
		ss, err := s.session(ctx, x, secret)
		if err != nil {
			return err
		}
		r, err := s.usable(ctx, x, ss)
		if err != nil {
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
			lim, lerr := loadLimits(ctx, x, r.ID, ss.SignerRef, s.now())
			if lerr != nil {
				return lerr
			}
			lim.Fails++
			if serr := saveLimits(ctx, x, r, ss.SignerRef, lim); serr != nil {
				return serr
			}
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
	for i := range r.Signers {
		if sg := &r.Signers[i]; sg.Ref == ss.SignerRef && sg.State != client.SignerReady && sg.State != client.SignerViewed {
			return nil, errf(409, "signer_not_ready", "signer is %s", sg.State)
		}
	}
	if err := signerLocked(ctx, x, r.ID, ss.SignerRef, now); err != nil {
		return nil, err
	}
	return r, nil
}

func appProof(r *storage.Request, ss *storage.Session) (until time.Time, reviewed bool) {
	if r.Assurance != client.AssuranceAppSession || ss.OpenedAt == nil {
		return time.Time{}, false
	}
	var a client.Assertion
	if json.Unmarshal(ss.Assertion, &a) != nil {
		return time.Time{}, false
	}
	if a.Assurance != client.AssuranceAppSession {
		return time.Time{}, a.Assurance == client.AssuranceAppReview
	}
	expiry := a.AuthenticatedAt.Add(30 * time.Minute)
	if a.AuthenticatedAt.After(ss.CreatedAt) || !ss.OpenedAt.Before(expiry) {
		return time.Time{}, true
	}
	return expiry, true
}

func passed(ctx context.Context, x storage.Tx, ss *storage.Session, r *storage.Request) (*storage.Challenge, error) {
	if until, _ := appProof(r, ss); !until.IsZero() {
		return nil, nil
	}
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
// Serving it as the whole page (full) records signer.viewed the first time,
// which signing requires. An embedded preview does not, because browsers may
// render none or only part of it.
func (s *Service) Document(ctx context.Context, secret, ip, ua string, full bool) ([]byte, error) {
	var d *storage.Document
	var legacy []byte
	err := s.tx(ctx, func(x storage.Tx) error {
		ss, err := s.session(ctx, x, secret)
		if err != nil {
			return err
		}
		r, err := s.usable(ctx, x, ss)
		if err != nil {
			return err
		}
		if _, err = passed(ctx, x, ss, r); err != nil {
			return err
		}
		t, err := s.load(ctx, x, "", ss.RequestID)
		if err != nil {
			return err
		}
		if sg := t.signer(ss.SignerRef); full && sg != nil && sg.State == client.SignerReady {
			sg.State = client.SignerViewed
			if eerr := t.event(client.EventSignerViewed, sg.Ref, map[string]string{"ip": ip, "user_agent": ua}); eerr != nil {
				return eerr
			}
			if ferr := t.finish(); ferr != nil {
				return ferr
			}
		}
		if d, err = x.Document(ctx, t.r.DocumentID); err != nil {
			return err
		}
		legacy, err = x.DocumentContent(ctx, d.ID)
		return err
	})
	if err != nil {
		return nil, err
	}
	return s.getBlob(ctx, d.SHA256, legacy)
}

// Submission is a signer's form submission with the request metadata that
// is recorded as evidence.
type Submission struct {
	Drawing string
	// Nonce is the form nonce of the session.
	Nonce string
	// Decline declines instead of signing.
	Decline bool
	// Consent is whether the signer ticked the consent box.
	Consent bool
	// DocumentSHA256 is the digest of the document the signer reviewed.
	DocumentSHA256 string
	// Reason is the optional decline reason.
	Reason string
	// IP and UserAgent are recorded in the signing event.
	IP, UserAgent string
}

// Submit signs or declines in one transaction that rechecks every
// precondition and writes the session, the challenge and the request only
// if none of them changed since they were read. A retry with the same
// session returns the first outcome.
func (s *Service) Submit(ctx context.Context, secret string, sub *Submission) error {
	var completed string
	err := s.tx(ctx, func(x storage.Tx) error {
		completed = ""
		ss, err := s.session(ctx, x, secret)
		if err != nil {
			return err
		}
		if !hmac.Equal([]byte(sub.Nonce), []byte(ss.Nonce)) {
			return errf(403, "bad_nonce", "the form does not belong to this session")
		}
		if ss.Outcome != "" {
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
		if sg == nil {
			return errNotFound
		}
		if sg.State == client.SignerWaiting {
			return errf(409, "not_your_turn", "an earlier signer has not signed yet")
		}
		if sg.State != client.SignerReady && sg.State != client.SignerViewed {
			return errf(409, "signer_not_ready", "signer is %s", sg.State)
		}
		if lerr := signerLocked(ctx, x, t.r.ID, ss.SignerRef, t.now); lerr != nil {
			return lerr
		}
		ch, err := passed(ctx, x, ss, t.r)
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
		if _, reviewed := appProof(t.r, ss); !sub.Decline && !reviewed && sg.State != client.SignerViewed {
			return errf(409, "document_not_viewed", "the document must be opened before it can be signed")
		}
		proof := evidence.Challenge{Method: client.AssuranceAppSession, Result: evidence.ChallengePassed}
		if ch != nil {
			proof.Method, proof.Attempts = evidence.ChallengeEmail, ch.Attempts
		}
		data := evidence.SignedData{
			DocumentSHA256: d.SHA256,
			Consent:        evidence.ConsentRecord{Version: t.r.ConsentVersion, Accepted: sub.Consent},
			Challenge:      proof,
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
			if fieldConsent(t.r.ConsentVersion) && sub.Drawing == "" {
				return errf(422, "invalid_request", "draw your signature for the assigned fields")
			}
			if sub.Drawing != "" {
				if json.Unmarshal([]byte(sub.Drawing), &data.Drawing) != nil || !validDrawing(data.Drawing) {
					return errf(422, "invalid_request", "invalid signature drawing")
				}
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
		if ch != nil {
			ch.UsedAt = &t.now
			if err := x.UpdateChallenge(ctx, ch); err != nil {
				return err
			}
		}
		return t.finish()
	})
	if err != nil {
		return err
	}
	if completed != "" {
		if err := s.Finalize(ctx, completed); err != nil {
			s.log.ErrorContext(ctx, "finalize failed; the worker will retry", "request_id", completed, "err", err)
		}
	}
	return nil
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
	if raw == "" || err != nil {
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
	subject := "Your code to confirm your email"
	body := "Your code is %s.\n\nEnter it on the signing page for %s within %d minutes. Entering the code confirms your email address. You still decide whether to sign.\n\nKeep this code private. If you didn't ask for it, ignore this email."
	if locale == "pt-PT" {
		subject = "Código para confirmar o seu email"
		body = "O seu código é %s.\n\nIntroduza o código na página de assinatura de %s nos próximos %d minutos. Este passo apenas confirma o seu email. Depois, pode decidir se quer assinar.\n\nNão partilhe o código. Se não o pediu, ignore este email."
	}
	return mail.Message{To: to, Subject: subject, Text: fmt.Sprintf(body, code, app, int(CodeTTL/time.Minute))}
}

func validDrawing(d [][][]int) bool {
	count := 0
	moved := false
	for _, stroke := range d {
		count += len(stroke)
		if len(stroke) == 0 || count > 1024 {
			return false
		}
		for i, p := range stroke {
			if len(p) != 2 || p[0] < 0 || p[0] > 720 || p[1] < 0 || p[1] > 216 {
				return false
			}
			if i > 0 && (p[0] != stroke[0][0] || p[1] != stroke[0][1]) {
				moved = true
			}
		}
	}
	return moved
}
