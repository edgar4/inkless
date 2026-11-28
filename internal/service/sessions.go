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

	"github.com/jackc/pgx/v5"

	"github.com/edgar4/inkless/client"
	"github.com/edgar4/inkless/evidence"
	"github.com/edgar4/inkless/internal/mail"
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
	var origins []string
	if err := s.db.QueryRow(ctx, `SELECT allowed_origins FROM applications WHERE id=$1`, app).Scan(&origins); err != nil {
		return nil, err
	}
	if !slices.Contains(origins, u.Scheme+"://"+u.Host) {
		return nil, errf(422, "return_url_not_allowed", "return_url origin is not allowed for this application")
	}
	var compact strings.Builder
	if b, err := json.Marshal(json.RawMessage(assertion)); err == nil {
		compact.Write(b)
	}

	tok := token()
	out := &client.Session{}
	err = s.withRequest(ctx, app, id, func(t *rtx) error {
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
		_, err := t.Exec(ctx, `INSERT INTO sessions (id, token_hash, request_id, signer_ref, assertion, return_url, nonce, created_at, link_expires_at)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)`, newID("ses"), sha(tok), id, ref, []byte(compact.String()), returnURL, token(), t.now, out.ExpiresAt)
		return err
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
	now := s.now()
	tag, err := s.db.Exec(ctx, `UPDATE sessions SET opened_at=$2, browser_hash=$3, ceremony_expires_at=$4, ip=$5, user_agent=$6
		WHERE token_hash=$1 AND opened_at IS NULL AND link_expires_at > $2`, sha(tok), now, sha(secret), now.Add(CeremonyTTL), ip, ua)
	if err != nil {
		return "", err
	}
	if tag.RowsAffected() != 1 {
		return "", errLinkInvalid
	}
	return secret, nil
}

type session struct {
	ID, RequestID, SignerRef, Nonce, ReturnURL, Outcome string
	Assertion                                           []byte
	Expires                                             time.Time
	CodeSends                                           int
}

func (s *Service) session(ctx context.Context, q querier, secret string, lock bool) (*session, error) {
	sql := `SELECT id, request_id, signer_ref, nonce, return_url, outcome, assertion, ceremony_expires_at, code_sends FROM sessions WHERE browser_hash=$1`
	if lock {
		sql += " FOR UPDATE"
	}
	var ss session
	err := q.QueryRow(ctx, sql, sha(secret)).Scan(&ss.ID, &ss.RequestID, &ss.SignerRef, &ss.Nonce, &ss.ReturnURL, &ss.Outcome, &ss.Assertion, &ss.Expires, &ss.CodeSends)
	if errors.Is(err, pgx.ErrNoRows) || secret == "" {
		return nil, errSessionInvalid
	}
	return &ss, err
}

type challenge struct {
	ID       string
	Hash     []byte
	Expires  time.Time
	Attempts int
	Passed   bool
	Used     bool
}

func latestChallenge(ctx context.Context, q querier, sessionID string, lock bool) (*challenge, error) {
	sql := `SELECT id, code_hash, expires_at, attempts, passed_at IS NOT NULL, used_at IS NOT NULL FROM challenges
		WHERE session_id=$1 AND NOT superseded ORDER BY created_at DESC LIMIT 1`
	if lock {
		sql += " FOR UPDATE"
	}
	var c challenge
	err := q.QueryRow(ctx, sql, sessionID).Scan(&c.ID, &c.Hash, &c.Expires, &c.Attempts, &c.Passed, &c.Used)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	return &c, err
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
	ss, err := s.session(ctx, s.db, secret, false)
	if err != nil {
		return nil, err
	}
	v, err := loadView(ctx, s.db, "", ss.RequestID)
	if err != nil {
		return nil, err
	}
	c := &Ceremony{Nonce: ss.Nonce, Locale: v.Locale, RequestID: v.ID, Outcome: ss.Outcome,
		CodeSendsLeft: CodeSends - ss.CodeSends, DocumentSHA256: v.Document.SHA256, Pages: v.Document.Pages,
		ConsentVersion: v.ConsentVersion, ConsentText: ConsentText(v.ConsentVersion, v.Locale)}
	if err := s.db.QueryRow(ctx, `SELECT a.name, a.brand_color FROM applications a JOIN signing_requests r ON r.application_id=a.id WHERE r.id=$1`, v.ID).Scan(&c.AppName, &c.BrandColor); err != nil {
		return nil, err
	}
	var sg client.Signer
	for _, x := range v.Signers {
		if x.Ref == ss.SignerRef {
			sg = x
		}
	}
	c.SignerName, c.SignerState, c.MaskedEmail = sg.Name, sg.State, maskEmail(sg.Email)
	if ss.Outcome != "" {
		c.ReturnURL = returnWith(ss.ReturnURL, v.ID, ss.Outcome)
		return c, nil
	}
	now := s.now()
	switch {
	case !now.Before(ss.Expires):
		c.Closed = "session_expired"
	case v.State != client.StateIssued && v.State != client.StatePartiallySigned:
		c.Closed = "request_" + v.State
	case !now.Before(v.ExpiresAt):
		c.Closed = "request_expired"
	case sg.State == client.SignerWaiting:
		c.Closed = "not_your_turn"
	case sg.State != client.SignerReady && sg.State != client.SignerViewed:
		c.Closed = "signer_" + sg.State
	default:
		c.Open = true
	}
	ch, err := latestChallenge(ctx, s.db, ss.ID, false)
	if err != nil {
		return nil, err
	}
	switch {
	case ch == nil:
		c.Challenge = "none"
	case ch.Passed && !ch.Used:
		c.Challenge = "passed"
	case ch.Attempts >= CodeAttempts:
		c.Challenge = "locked"
	case !now.Before(ch.Expires):
		c.Challenge = "expired"
	default:
		c.Challenge, c.AttemptsLeft = "pending", CodeAttempts-ch.Attempts
	}
	return c, nil
}

// SendCode emails a new 6-digit code to the signer's own address.
func (s *Service) SendCode(ctx context.Context, secret string) error {
	var msg mail.Message
	err := s.tx(ctx, func(tx pgx.Tx) error {
		ss, err := s.session(ctx, tx, secret, true)
		if err != nil {
			return err
		}
		if err := s.usable(ctx, tx, ss); err != nil {
			return err
		}
		if ch, err := latestChallenge(ctx, tx, ss.ID, false); err != nil {
			return err
		} else if ch != nil && ch.Passed && !ch.Used {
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
		if _, err := tx.Exec(ctx, `UPDATE challenges SET superseded=true WHERE session_id=$1`, ss.ID); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO challenges (id, session_id, code_hash, created_at, expires_at) VALUES ($1,$2,$3,$4,$5)`,
			chID, ss.ID, s.hmac("code", chID, code), now, now.Add(CodeTTL)); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE sessions SET code_sends = code_sends + 1 WHERE id=$1`, ss.ID); err != nil {
			return err
		}
		var email, appName, locale string
		if err := tx.QueryRow(ctx, `SELECT s.email, a.name, r.locale FROM signers s JOIN signing_requests r ON r.id=s.request_id
			JOIN applications a ON a.id=r.application_id WHERE s.request_id=$1 AND s.ref=$2`, ss.RequestID, ss.SignerRef).Scan(&email, &appName, &locale); err != nil {
			return err
		}
		msg = codeMessage(email, appName, locale, code)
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
	err := s.tx(ctx, func(tx pgx.Tx) error {
		ss, err := s.session(ctx, tx, secret, true)
		if err != nil {
			return err
		}
		if err := s.usable(ctx, tx, ss); err != nil {
			return err
		}
		ch, err := latestChallenge(ctx, tx, ss.ID, true)
		switch {
		case err != nil:
			return err
		case ch == nil:
			return errf(409, "no_code", "request a code first")
		case ch.Passed:
			return nil
		case ch.Attempts >= CodeAttempts:
			return errf(429, "code_locked", "too many wrong codes; request a new code")
		case !s.now().Before(ch.Expires):
			return errf(410, "code_expired", "the code has expired; request a new code")
		}
		ok := hmac.Equal(ch.Hash, s.hmac("code", ch.ID, strings.TrimSpace(code)))
		if _, err := tx.Exec(ctx, `UPDATE challenges SET attempts = attempts + 1, passed_at = CASE WHEN $2 THEN $3::timestamptz END WHERE id=$1`, ch.ID, ok, s.now()); err != nil {
			return err
		}
		if !ok {
			result = errf(422, "code_incorrect", "the code is incorrect")
		}
		return nil
	})
	if err != nil {
		return err
	}
	return result
}

// usable checks that the session may still act; it does not lock the request.
func (s *Service) usable(ctx context.Context, q querier, ss *session) error {
	if ss.Outcome != "" {
		return errf(409, "session_finished", "this session is finished")
	}
	if !s.now().Before(ss.Expires) {
		return errSessionExpired
	}
	v, err := loadView(ctx, q, "", ss.RequestID)
	if err != nil {
		return err
	}
	if v.State != client.StateIssued && v.State != client.StatePartiallySigned {
		return errRequestClosed
	}
	if !s.now().Before(v.ExpiresAt) {
		return errExpired
	}
	for _, sg := range v.Signers {
		if sg.Ref == ss.SignerRef && sg.State != client.SignerReady && sg.State != client.SignerViewed {
			return errf(409, "signer_not_ready", "signer is %s", sg.State)
		}
	}
	return nil
}

// passed reports whether the session holds a passed, unused challenge.
func (s *Service) passed(ctx context.Context, q querier, ss *session, lock bool) (*challenge, error) {
	ch, err := latestChallenge(ctx, q, ss.ID, lock)
	if err != nil {
		return nil, err
	}
	if ch == nil || !ch.Passed || ch.Used {
		return nil, errf(409, "challenge_required", "verify the email code first")
	}
	return ch, nil
}

// Document returns the exact stored PDF for review after the code passed.
func (s *Service) Document(ctx context.Context, secret string) ([]byte, error) {
	ss, err := s.session(ctx, s.db, secret, false)
	if err != nil {
		return nil, err
	}
	if err := s.usable(ctx, s.db, ss); err != nil {
		return nil, err
	}
	if _, err := s.passed(ctx, s.db, ss, false); err != nil {
		return nil, err
	}
	var b []byte
	err = s.db.QueryRow(ctx, `SELECT d.content FROM documents d JOIN signing_requests r ON r.document_id=d.id WHERE r.id=$1`, ss.RequestID).Scan(&b)
	return b, err
}

// MarkViewed records signer.viewed the first time the review is shown.
func (s *Service) MarkViewed(ctx context.Context, secret, ip, ua string) error {
	return s.tx(ctx, func(tx pgx.Tx) error {
		ss, err := s.session(ctx, tx, secret, true)
		if err != nil {
			return err
		}
		if _, err := s.passed(ctx, tx, ss, false); err != nil {
			return err
		}
		t, err := s.lock(ctx, tx, "", ss.RequestID)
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

// Submit signs or declines in one transaction that locks the session and the
// request and rechecks every precondition. A retry with the same session
// returns the first outcome.
func (s *Service) Submit(ctx context.Context, secret string, sub Submission) (string, error) {
	var redirect, completed string
	err := s.tx(ctx, func(tx pgx.Tx) error {
		ss, err := s.session(ctx, tx, secret, true)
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
		t, err := s.lock(ctx, tx, "", ss.RequestID)
		if err != nil {
			return err
		}
		switch {
		case !t.now.Before(ss.Expires):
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
		ch, err := s.passed(ctx, tx, ss, true)
		if err != nil {
			return err
		}
		d0 := t.r.Document.SHA256
		if sub.DocumentSHA256 != d0 {
			return errf(409, "document_mismatch", "the reviewed document is not the stored document")
		}
		data := evidence.SignedData{
			DocumentSHA256: d0,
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
		if _, err := tx.Exec(ctx, `UPDATE challenges SET used_at=$2 WHERE id=$1`, ch.ID, t.now); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE sessions SET outcome=$2, outcome_at=$3 WHERE id=$1`, ss.ID, outcome, t.now); err != nil {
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
		return mail.Message{To: to, Subject: "O seu código de assinatura",
			Text: fmt.Sprintf("O seu código para assinar um documento de %s é %s. É válido durante 10 minutos. Se não estava à espera deste email, ignore-o.", app, code)}
	}
	return mail.Message{To: to, Subject: "Your signing code",
		Text: fmt.Sprintf("Your code to sign a document from %s is %s. It is valid for 10 minutes. If you did not expect this email, ignore it.", app, code)}
}
