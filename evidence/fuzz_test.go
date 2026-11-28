package evidence_test

import (
	"encoding/json"
	"os"
	"path"
	"strings"
	"testing"

	"github.com/edgar4/inkless/evidence"
)

var fuzzLimits = evidence.Limits{MaxFiles: 16, MaxFileSize: 1 << 20, MaxTotalSize: 4 << 20}

func fixtureFiles(tb testing.TB) map[string][]byte {
	tb.Helper()
	data, err := os.ReadFile("../testdata/fixture/evidence.zip")
	if err != nil {
		tb.Fatal(err)
	}
	files, err := evidence.ReadZip(data, evidence.DefaultLimits)
	if err != nil {
		tb.Fatal(err)
	}
	return files
}

func FuzzReadZip(f *testing.F) {
	data, err := os.ReadFile("../testdata/fixture/evidence.zip")
	if err != nil {
		f.Fatal(err)
	}
	f.Add(data)
	f.Add([]byte("PK\x05\x06\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"))
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, data []byte) {
		files, err := evidence.ReadZip(data, fuzzLimits)
		if err != nil {
			return
		}
		var total int64
		for name, b := range files {
			if name == "" || path.Clean(name) != name || path.IsAbs(name) || strings.HasPrefix(name, "../") || strings.Contains(name, `\`) {
				t.Fatalf("unsafe name accepted: %q", name)
			}
			if int64(len(b)) > fuzzLimits.MaxFileSize {
				t.Fatalf("%s exceeds the file limit", name)
			}
			total += int64(len(b))
		}
		if len(files) > fuzzLimits.MaxFiles || total > fuzzLimits.MaxTotalSize {
			t.Fatalf("limits exceeded: %d files, %d bytes", len(files), total)
		}
	})
}

func FuzzParseKeyList(f *testing.F) {
	files := fixtureFiles(f)
	f.Add(files[evidence.FileKeyList])
	f.Add([]byte(`{"payload":"e30","protected":"e30","signature":""}`))
	f.Add([]byte(`{}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		kl, thumbprint, err := evidence.ParseKeyList(data)
		if err != nil {
			return
		}
		if kl == nil || thumbprint == "" || kl.Format != evidence.KeyListFormat {
			t.Fatalf("accepted key list is incomplete: %+v %q", kl, thumbprint)
		}
		for i := range kl.Keys {
			if k := &kl.Keys[i]; kl.Find(k.KID) == nil {
				t.Fatalf("Find misses listed kid %q", k.KID)
			}
		}
	})
}

func FuzzCheckChain(f *testing.F) {
	files := fixtureFiles(f)
	f.Add(files[evidence.FileEvidence])
	f.Add([]byte(`{"events":[]}`))
	f.Add([]byte(`{"events":[{"seq":1,"prev_hash":"` + evidence.GenesisPrevHash + `"}]}`))
	f.Add([]byte(`{"events":[null]}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		if evidence.CheckChain(data) != nil {
			return
		}
		var doc struct {
			Events []evidence.Event `json:"events"`
		}
		if err := json.Unmarshal(data, &doc); err != nil || len(doc.Events) == 0 {
			t.Fatalf("accepted chain without readable events: %v", err)
		}
		if doc.Events[0].PrevHash != evidence.GenesisPrevHash {
			t.Fatalf("first event does not chain to genesis")
		}
		for i, e := range doc.Events {
			if e.Seq != int64(i+1) {
				t.Fatalf("event %d has seq %d", i+1, e.Seq)
			}
		}
	})
}
