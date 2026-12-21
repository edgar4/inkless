package mail

import (
	"bufio"
	"context"
	"log/slog"
	"net"
	"strings"
	"testing"
)

func fakeRelay(t *testing.T) (addr string, got <-chan string) {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	msgs := make(chan string, 1)
	go func() {
		c, acceptErr := l.Accept()
		if acceptErr != nil {
			return
		}
		defer func() { _ = c.Close() }()
		r := bufio.NewReader(c)
		say := func(s string) { _, _ = c.Write([]byte(s + "\r\n")) }
		say("220 synthetic")
		var data strings.Builder
		inData := false
		for {
			line, readErr := r.ReadString('\n')
			if readErr != nil {
				return
			}
			switch {
			case inData && line == ".\r\n":
				inData = false
				say("250 ok")
				msgs <- data.String()
			case inData:
				data.WriteString(line)
			case strings.HasPrefix(line, "EHLO"):
				say("250 synthetic")
			case strings.HasPrefix(line, "DATA"):
				inData = true
				say("354 go")
			case strings.HasPrefix(line, "QUIT"):
				say("221 bye")
				return
			default:
				say("250 ok")
			}
		}
	}()
	return l.Addr().String(), msgs
}

func TestSMTPSend(t *testing.T) {
	addr, got := fakeRelay(t)
	m, err := ParseSMTP("smtp://"+addr+"?from=inkless@example.test", "")
	if err != nil {
		t.Fatal(err)
	}
	if err := m.Send(context.Background(), Message{To: "signer@example.test", Subject: "O seu código", Text: "Código 123456"}); err != nil {
		t.Fatal(err)
	}
	msg := <-got
	for _, want := range []string{"From: inkless@example.test", "To: signer@example.test", "=?utf-8?q?O_seu_c=C3=B3digo?=", "C=C3=B3digo 123456"} {
		if !strings.Contains(msg, want) {
			t.Errorf("missing %q in\n%s", want, msg)
		}
	}
	if _, err := ParseSMTP("http://x", ""); err == nil {
		t.Error("accepted http URL")
	}
}

func TestSMTPAllowPlaintext(t *testing.T) {
	addr, got := fakeRelay(t)
	m, err := ParseSMTP("smtp://mailpit:1025?from=inkless@example.test", "")
	if err != nil {
		t.Fatal(err)
	}
	m.addr, m.AllowPlaintext = addr, true
	if err := m.Send(context.Background(), Message{To: "signer@example.test", Subject: "s", Text: "t"}); err != nil {
		t.Fatal(err)
	}
	<-got
}

func TestSMTPRefusesPlaintextRemote(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = l.Close() }()
	go func() {
		c, acceptErr := l.Accept()
		if acceptErr != nil {
			return
		}
		defer func() { _ = c.Close() }()
		r := bufio.NewReader(c)
		_, _ = c.Write([]byte("220 synthetic\r\n"))
		for {
			line, readErr := r.ReadString('\n')
			if readErr != nil {
				return
			}
			if strings.HasPrefix(line, "QUIT") {
				_, _ = c.Write([]byte("221 bye\r\n"))
				return
			}
			_, _ = c.Write([]byte("250 ok\r\n"))
		}
	}()
	m, err := ParseSMTP("smtp://user:secret@mail.example.test?from=inkless@example.test", "")
	if err != nil {
		t.Fatal(err)
	}
	m.addr = l.Addr().String()
	err = m.Send(context.Background(), Message{To: "signer@example.test", Subject: "s", Text: "t"})
	if err == nil || !strings.Contains(err.Error(), "without TLS") {
		t.Fatalf("want refusal, got %v", err)
	}
}

func TestLogMasksRecipient(t *testing.T) {
	var buf strings.Builder
	l := Log{Logger: slog.New(slog.NewTextHandler(&buf, nil))}
	if err := l.Send(context.Background(), Message{To: "signer@example.test", Subject: "s", Text: "Your code is 123456."}); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	if !strings.Contains(out, "123456") || !strings.Contains(out, "s***@example.test") || strings.Contains(out, "signer@") {
		t.Fatalf("unexpected log: %s", out)
	}
}

func TestSMTPCheck(t *testing.T) {
	addr, got := fakeRelay(t)
	m, err := ParseSMTP("smtp://"+addr+"?from=inkless@example.test", "")
	if err != nil {
		t.Fatal(err)
	}
	if err = m.Check(context.Background()); err != nil {
		t.Fatal(err)
	}
	select {
	case msg := <-got:
		t.Fatalf("Check sent a message: %s", msg)
	default:
	}
	m.addr = "127.0.0.1:1"
	if m.Check(context.Background()) == nil {
		t.Fatal("an unreachable relay must fail")
	}
}
