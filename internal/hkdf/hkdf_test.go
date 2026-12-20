package hkdf

import (
	"bytes"
	"crypto"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/sha512"
	"hash"
	"testing"
)

func TestExtractAndExpandLongKeys(t *testing.T) {
	cases := []struct {
		name     string
		hash     crypto.Hash
		newHash  func() hash.Hash
		saltLen  int
		ikmLen   int
		info     string
		outLen   int
	}{
		{"sha256_salt_65", crypto.SHA256, sha256.New, 65, 32, "test-info", 32},
		{"sha256_salt_200", crypto.SHA256, sha256.New, 200, 48, "longer-info", 48},
		{"sha384_salt_129", crypto.SHA384, sha512.New384, 129, 48, "test-info-384", 48},
		{"sha384_salt_256", crypto.SHA384, sha512.New384, 256, 64, "longer-info-384", 64},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			salt := bytes.Repeat([]byte{0xab}, tc.saltLen)
			ikm := bytes.Repeat([]byte{0xcd}, tc.ikmLen)

			gotPRK := Extract(tc.hash, ikm, salt)

			mac := hmac.New(tc.newHash, salt)
			mac.Write(ikm)
			wantPRK := mac.Sum(nil)

			if !bytes.Equal(gotPRK, wantPRK) {
				t.Fatalf("Extract mismatch:\n got %x\nwant %x", gotPRK, wantPRK)
			}

			// Also verify Expand when given an oversized PRK (> blockSize).
			longPRK := bytes.Repeat([]byte{0xef}, tc.saltLen)
			gotOKM := Expand(tc.hash, longPRK, tc.info, tc.outLen)

			// Compute reference RFC 5869 Expand using stdlib hmac.
			var wantOKM, prev []byte
			for ctr := byte(1); len(wantOKM) < tc.outLen; ctr++ {
				m := hmac.New(tc.newHash, longPRK)
				m.Write(prev)
				m.Write([]byte(tc.info))
				m.Write([]byte{ctr})
				prev = m.Sum(nil)
				wantOKM = append(wantOKM, prev...)
			}
			wantOKM = wantOKM[:tc.outLen]

			if !bytes.Equal(gotOKM, wantOKM) {
				t.Fatalf("Expand mismatch:\n got %x\nwant %x", gotOKM, wantOKM)
			}
		})
	}
}
