package curl

import (
	"context"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/edgar4/inkless/internal/service"
	"github.com/edgar4/inkless/internal/testenv"
)

func TestSend(t *testing.T) {
	for _, tool := range []string{"bash", "curl", "jq", "uuidgen", "shasum"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("%s is not installed", tool)
		}
	}
	ctx := context.Background()
	dbURL, drop, err := testenv.Database(ctx, "sqlite")
	if err != nil {
		t.Fatal(err)
	}
	defer drop()
	env, err := testenv.Start(ctx, dbURL)
	if err != nil {
		t.Fatal(err)
	}
	defer env.Close()
	creds, err := env.Service.CreateApplication(ctx, &service.ApplicationSettings{Name: "Synthetic"})
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(ctx, "bash", "send.sh", "../../cmd/inkless/sample.pdf", "Sam Sample", "sam@example.test")
	cmd.Env = append(os.Environ(), "INKLESS_API_URL="+env.URL, "INKLESS_API_KEY="+creds.APIKey)
	out, err := cmd.CombinedOutput()
	if err != nil || !strings.HasPrefix(string(out), "req_") {
		t.Fatalf("send.sh: %v\n%s", err, out)
	}
	for range 200 {
		if env.Mailer.LastInvite("sam@example.test") != "" {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatal("no invitation was sent")
}
