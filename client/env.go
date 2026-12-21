package client

import (
	"bufio"
	"os"
	"path/filepath"
	"strings"
)

// DefaultBaseURL is the address of a local development server.
const DefaultBaseURL = "http://127.0.0.1:8080"

// DevEnvFile is where inkless dev writes the dev app's settings.
var DevEnvFile = filepath.Join(".inkless", "dev.env")

// FromEnv returns a Client configured by INKLESS_API_URL and
// INKLESS_API_KEY, read with Getenv, so a program started next to inkless
// dev needs no configuration. The URL defaults to DefaultBaseURL.
func FromEnv() *Client {
	base := Getenv("INKLESS_API_URL")
	if base == "" {
		base = DefaultBaseURL
	}
	return New(strings.TrimRight(base, "/"), Getenv("INKLESS_API_KEY"))
}

// Getenv returns the environment variable name or, when it is unset, its
// value in DevEnvFile. DevEnvFile is read only when the environment sets
// neither INKLESS_API_URL nor INKLESS_API_KEY, so a key from the environment
// is never sent to an address from the file.
func Getenv(name string) string {
	if v := os.Getenv(name); v != "" {
		return v
	}
	if os.Getenv("INKLESS_API_URL") != "" || os.Getenv("INKLESS_API_KEY") != "" {
		return ""
	}
	f, err := os.Open(DevEnvFile) //nolint:gosec // G304: a fixed path that inkless dev writes
	if err != nil {
		return ""
	}
	defer func() { _ = f.Close() }()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		if v, ok := strings.CutPrefix(sc.Text(), name+"="); ok {
			return v
		}
	}
	return ""
}
