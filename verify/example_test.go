package verify_test

import (
	"crypto/x509"
	"fmt"
	"log"
	"os"
	"strings"

	"github.com/edgar4/inkless/verify"
)

func pool(path string) *x509.CertPool {
	pem, err := os.ReadFile(path)
	if err != nil {
		log.Fatal(err)
	}
	p := x509.NewCertPool()
	if !p.AppendCertsFromPEM(pem) {
		log.Fatalf("%s: no certificates", path)
	}
	return p
}

// ExamplePackage verifies the evidence package of a completed signing request
// against a pinned key-list root and the seal and timestamp trust anchors.
// Without those anchors the affected checks would be indeterminate.
func ExamplePackage() {
	zip, err := os.ReadFile("../testdata/fixture/evidence.zip")
	if err != nil {
		log.Fatal(err)
	}
	root, err := os.ReadFile("../testdata/fixture/root.txt")
	if err != nil {
		log.Fatal(err)
	}
	report := verify.Package(zip, verify.Options{
		KeyListRoot: strings.TrimSpace(string(root)),
		SealRoots:   pool("../testdata/fixture/seal-ca.pem"),
		TSARoots:    pool("../testdata/fixture/tsa-ca.pem"),
	})
	fmt.Println("result:", report.Result)
	for _, c := range report.Checks {
		fmt.Printf("%s: %s\n", c.Name, c.Status)
	}
	// Output:
	// result: passed
	// package: passed
	// evidence: passed
	// document: passed
	// seal: passed
	// attribution: passed
	// timestamp: passed
}
