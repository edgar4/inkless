package service

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"time"

	"github.com/edgar4/inkless/blob"
	"github.com/edgar4/inkless/storage"
)

// Check statuses.
const (
	CheckOK   = "ok"
	CheckWarn = "warn"
	CheckFail = "fail"
)

// Check is the result of one health check.
type Check struct {
	Name   string `json:"name"`
	Status string `json:"status"`
	Detail string `json:"detail,omitempty"`
}

// Ready checks what every request needs: the database and the document
// store. It is cheap enough for a load balancer to call often.
func (s *Service) Ready(ctx context.Context) []Check {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	return []Check{
		check("database", s.tx(ctx, func(x storage.Tx) error {
			_, err := x.Setting(ctx, "server_secret")
			if errors.Is(err, storage.ErrNotFound) {
				return nil
			}
			return err
		})),
		check("document store", func() error {
			_, err := s.cfg.Blobs.Get(ctx, blob.Key("0000000000000000000000000000000000000000000000000000000000000000"))
			if errors.Is(err, blob.ErrNotFound) {
				return nil
			}
			return err
		}()),
	}
}

// Diagnose runs Ready's checks and also writes a small probe object to the
// document store, and checks the signing keys, the timestamp authority, the
// mail relay and the webhook queue.
func (s *Service) Diagnose(ctx context.Context) []Check {
	out := s.Ready(ctx)
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	probe := fmt.Appendf(nil, "inkless doctor %d\n", time.Now().UnixNano())
	sum := sha256.Sum256(probe)
	key := blob.Key(hex.EncodeToString(sum[:]))
	err := s.cfg.Blobs.Put(ctx, key, probe)
	if err == nil {
		var got []byte
		if got, err = s.cfg.Blobs.Get(ctx, key); err == nil && !bytes.Equal(got, probe) {
			err = errors.New("read back different bytes")
		}
	}
	out = append(out, check("document store write", err), s.keysCheck())
	tsaCheck := Check{Name: "timestamp authority", Status: CheckWarn, Detail: "built-in test authority: not for real documents"}
	if s.cfg.Keys == nil || s.cfg.Keys.DevTSA == nil {
		_, err = s.tsa.Timestamp(ctx, []byte("inkless doctor"))
		tsaCheck = check("timestamp authority", err)
	}
	out = append(out, tsaCheck)
	mailCheck := Check{Name: "mail relay", Status: CheckWarn, Detail: "no INKLESS_SMTP_URL: emails are only logged"}
	if m, ok := s.cfg.Mailer.(interface{ Check(context.Context) error }); ok {
		mailCheck = check("mail relay", m.Check(ctx))
	}
	out = append(out, mailCheck)
	var late []storage.Delivery
	err = s.tx(ctx, func(x storage.Tx) error {
		var derr error
		late, derr = x.DueDeliveries(ctx, s.now().Add(-10*time.Minute), 1)
		return derr
	})
	queue := check("webhook queue", err)
	if err == nil && len(late) > 0 {
		queue = Check{Name: "webhook queue", Status: CheckWarn, Detail: "deliveries have been due for more than 10 minutes"}
	}
	return append(out, queue)
}

func (s *Service) keysCheck() Check {
	k := s.cfg.Keys
	switch {
	case k == nil || len(k.SealChain) == 0:
		return Check{Name: "signing keys", Status: CheckFail, Detail: "no signing keys loaded"}
	case k.DevTSA != nil:
		return Check{Name: "signing keys", Status: CheckWarn, Detail: "development keys: not for real documents"}
	}
	left := time.Until(k.SealChain[0].NotAfter)
	switch {
	case left <= 0:
		return Check{Name: "signing keys", Status: CheckFail, Detail: "the seal certificate has expired"}
	case left < 30*24*time.Hour:
		return Check{Name: "signing keys", Status: CheckWarn, Detail: fmt.Sprintf("the seal certificate expires in %d days", int(left.Hours()/24))}
	}
	return Check{Name: "signing keys", Status: CheckOK, Detail: "seal certificate valid until " + k.SealChain[0].NotAfter.UTC().Format("2 January 2006")}
}

func check(name string, err error) Check {
	if err != nil {
		return Check{Name: name, Status: CheckFail, Detail: err.Error()}
	}
	return Check{Name: name, Status: CheckOK}
}
