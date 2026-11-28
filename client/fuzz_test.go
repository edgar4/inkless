package client_test

import (
	"encoding/base64"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/edgar4/inkless/client"
)

func FuzzVerifyWebhook(f *testing.F) {
	secrets := []string{"whsec_" + base64.StdEncoding.EncodeToString([]byte("synthetic-new-secret"))}
	now := time.Unix(1_800_000_000, 0)
	body := []byte(`{"id":"evt_1","type":"request.issued","sequence":1}`)
	sig, err := client.SignWebhook(secrets, "evt_1", now, body)
	if err != nil {
		f.Fatal(err)
	}
	ts := strconv.FormatInt(now.Unix(), 10)
	f.Add("evt_1", ts, sig, body)
	f.Add("evt_1", ts, sig, append([]byte(" "), body...))
	f.Add("evt_2", ts, sig, body)
	f.Add("evt_1", "1", sig, body)
	f.Add("evt_1", ts, "v1,AAAA "+sig, body)
	f.Add("", "", "", []byte(nil))
	f.Fuzz(func(t *testing.T, id, ts, sig string, body []byte) {
		h := http.Header{}
		h.Set("webhook-id", id)
		h.Set("webhook-timestamp", ts)
		h.Set("webhook-signature", sig)
		ev, err := client.VerifyWebhook(secrets, h, body, now)
		if err != nil {
			return
		}
		sent, perr := strconv.ParseInt(ts, 10, 64)
		if perr != nil {
			t.Fatalf("accepted unparsable timestamp %q", ts)
		}
		want, serr := client.SignWebhook(secrets, id, time.Unix(sent, 0), body)
		if serr != nil || !slices.Contains(strings.Fields(sig), want) {
			t.Fatalf("accepted a signature that does not match: %q", sig)
		}
		if ev.ID != id {
			t.Fatalf("event id %q differs from header %q", ev.ID, id)
		}
	})
}
