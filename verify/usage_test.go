package verify

import (
	"crypto/x509"
	"encoding/asn1"
	"testing"
)

func TestCheckSealUsage(t *testing.T) {
	docSigning := []asn1.ObjectIdentifier{oidDocumentSigning}
	for name, tc := range map[string]struct {
		cert *x509.Certificate
		ok   bool
	}{
		"digital signature":         {&x509.Certificate{KeyUsage: x509.KeyUsageDigitalSignature}, true},
		"content commitment":        {&x509.Certificate{KeyUsage: x509.KeyUsageContentCommitment}, true},
		"document signing":          {&x509.Certificate{KeyUsage: x509.KeyUsageDigitalSignature, UnknownExtKeyUsage: docSigning}, true},
		"any extended":              {&x509.Certificate{KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}}, true},
		"no key usage":              {&x509.Certificate{}, false},
		"key encipherment only":     {&x509.Certificate{KeyUsage: x509.KeyUsageKeyEncipherment}, false},
		"server auth only":          {&x509.Certificate{KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}, false},
		"time stamping certificate": {&x509.Certificate{KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageTimeStamping}}, false},
	} {
		t.Run(name, func(t *testing.T) {
			if err := checkSealUsage(tc.cert); (err == nil) != tc.ok {
				t.Fatalf("err = %v, want ok=%v", err, tc.ok)
			}
		})
	}
}
