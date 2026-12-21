package mail

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"mime"
	"mime/quotedprintable"
	"net"
	"net/smtp"
	"net/url"
	"strings"
	"time"
)

// SMTP sends mail through one relay. Plain smtp:// requires STARTTLS and
// smtps:// uses implicit TLS. Only a loopback relay, or any relay when
// AllowPlaintext is set, may be used without TLS. Credentials are never sent
// without TLS.
type SMTP struct {
	// AllowPlaintext permits relays without TLS, such as a development mail
	// catcher on another host. Development mode only.
	AllowPlaintext bool

	addr, host, from string
	implicitTLS      bool
	auth             smtp.Auth
}

// ParseSMTP reads smtp://user:password@host:port?from=address or smtps://.
// Without from, mail comes from defaultFrom.
func ParseSMTP(raw, defaultFrom string) (*SMTP, error) {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "smtp" && u.Scheme != "smtps") || u.Hostname() == "" {
		return nil, fmt.Errorf("mail: SMTP URL must be smtp://[user:password@]host[:port][?from=address] or smtps://")
	}
	m := &SMTP{host: u.Hostname(), from: u.Query().Get("from"), implicitTLS: u.Scheme == "smtps"}
	if m.from == "" {
		m.from = defaultFrom
	}
	port := u.Port()
	if port == "" {
		port = map[bool]string{true: "465", false: "587"}[m.implicitTLS]
	}
	m.addr = net.JoinHostPort(m.host, port)
	if u.User != nil {
		pw, _ := u.User.Password()
		m.auth = smtp.PlainAuth("", u.User.Username(), pw, m.host)
	}
	return m, nil
}

// Send delivers msg through the relay. The dial, and the whole exchange, end
// at ctx's deadline, or after a minute when ctx has none.
func (m *SMTP) Send(ctx context.Context, msg Message) error {
	return m.session(ctx, func(c *smtp.Client) error { return m.deliver(c, msg) })
}

// Check connects, secures and authenticates to the relay without sending.
func (m *SMTP) Check(ctx context.Context) error {
	return m.session(ctx, m.hello)
}

func (m *SMTP) session(ctx context.Context, fn func(*smtp.Client) error) error {
	conn, err := m.dial(ctx)
	if err != nil {
		return fmt.Errorf("mail: connect to relay: %w", err)
	}
	deadline, ok := ctx.Deadline()
	if !ok {
		deadline = time.Now().Add(time.Minute)
	}
	if err = conn.SetDeadline(deadline); err != nil {
		_ = conn.Close()
		return fmt.Errorf("mail: set deadline: %w", err)
	}
	c, err := smtp.NewClient(conn, m.host)
	if err != nil {
		_ = conn.Close()
		return fmt.Errorf("mail: smtp greeting: %w", err)
	}
	defer func() { _ = c.Close() }()
	if ferr := fn(c); ferr != nil {
		return ferr
	}
	if err = c.Quit(); err != nil {
		return fmt.Errorf("mail: quit: %w", err)
	}
	return nil
}

func (m *SMTP) dial(ctx context.Context) (net.Conn, error) {
	d := net.Dialer{Timeout: 15 * time.Second}
	if m.implicitTLS {
		return (&tls.Dialer{NetDialer: &d, Config: &tls.Config{ServerName: m.host, MinVersion: tls.VersionTLS12}}).DialContext(ctx, "tcp", m.addr) //nolint:wrapcheck // wrapped by Send
	}
	return d.DialContext(ctx, "tcp", m.addr) //nolint:wrapcheck // wrapped by Send
}

func (m *SMTP) hello(c *smtp.Client) error {
	var err error
	secure := m.implicitTLS
	if ok, _ := c.Extension("STARTTLS"); ok && !secure {
		if err = c.StartTLS(&tls.Config{ServerName: m.host, MinVersion: tls.VersionTLS12}); err != nil {
			return fmt.Errorf("mail: starttls: %w", err)
		}
		secure = true
	}
	if !secure && !m.AllowPlaintext && !isLoopback(m.host) {
		return errors.New("mail: relay does not offer STARTTLS; refusing to send without TLS")
	}
	if m.auth != nil {
		if err = c.Auth(m.auth); err != nil {
			return fmt.Errorf("mail: auth: %w", err)
		}
	}
	return nil
}

func (m *SMTP) deliver(c *smtp.Client, msg Message) error {
	err := m.hello(c)
	if err != nil {
		return err
	}
	if err = c.Mail(m.from); err != nil {
		return fmt.Errorf("mail: sender rejected: %w", err)
	}
	if err = c.Rcpt(msg.To); err != nil {
		return fmt.Errorf("mail: recipient rejected: %w", err)
	}
	w, err := c.Data()
	if err != nil {
		return fmt.Errorf("mail: data: %w", err)
	}
	if _, err = w.Write(m.format(msg)); err != nil {
		return fmt.Errorf("mail: write body: %w", err)
	}
	if err = w.Close(); err != nil {
		return fmt.Errorf("mail: finish body: %w", err)
	}
	return nil
}

func isLoopback(host string) bool {
	if host == "localhost" || strings.HasSuffix(host, ".localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func (m *SMTP) format(msg Message) []byte {
	id := make([]byte, 12)
	_, _ = rand.Read(id)
	domain := m.from[strings.LastIndex(m.from, "@")+1:]
	var b bytes.Buffer
	fmt.Fprintf(&b, "From: %s\r\nTo: %s\r\nSubject: %s\r\nDate: %s\r\nMessage-ID: <%s@%s>\r\n", m.from, msg.To,
		mime.QEncoding.Encode("utf-8", msg.Subject), time.Now().UTC().Format(time.RFC1123Z), hex.EncodeToString(id), domain)
	b.WriteString("MIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: quoted-printable\r\nAuto-Submitted: auto-generated\r\n\r\n")
	qp := quotedprintable.NewWriter(&b)
	_, _ = qp.Write([]byte(strings.ReplaceAll(msg.Text, "\n", "\r\n")))
	_ = qp.Close()
	return b.Bytes()
}
