package mail

import (
	"bufio"
	"context"
	"net"
	"strings"
	"testing"
)

func TestSMTPSend(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	got := make(chan string, 1)
	go func() {
		c, err := l.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		r := bufio.NewReader(c)
		say := func(s string) { _, _ = c.Write([]byte(s + "\r\n")) }
		say("220 synthetic")
		var data strings.Builder
		inData := false
		for {
			line, err := r.ReadString('\n')
			if err != nil {
				return
			}
			switch {
			case inData && line == ".\r\n":
				inData = false
				say("250 ok")
				got <- data.String()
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
	m, err := ParseSMTP("smtp://"+l.Addr().String()+"?from=inkless@example.test", "")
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
