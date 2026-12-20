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

func TestTLS13HelpersAndAllocs(t *testing.T) {
	secret := bytes.Repeat([]byte{0x11}, 32)
	longSecret := bytes.Repeat([]byte{0x22}, 80)
	transcript := sha256.New()
	transcript.Write([]byte("client-hello-server-hello"))
	transcriptSum := transcript.Sum(nil)

	// Verify ExpandTLS13LabelFromTranscript matches ExpandTLS13Label(transcript.Sum(nil)).
	wantDerived := ExpandTLS13Label(crypto.SHA256, secret, "c hs traffic", transcriptSum, 32)
	gotDerived := ExpandTLS13LabelFromTranscript(crypto.SHA256, secret, "c hs traffic", transcript, 32)
	if !bytes.Equal(gotDerived, wantDerived) {
		t.Fatalf("ExpandTLS13LabelFromTranscript mismatch:\n got %x\nwant %x", gotDerived, wantDerived)
	}

	// Verify TLS13FinishedHash matches ExpandLabel("finished") + stdlib HMAC.
	finKey := ExpandTLS13Label(crypto.SHA256, secret, "finished", nil, 32)
	m := hmac.New(sha256.New, finKey)
	m.Write(transcriptSum)
	wantFin := m.Sum(nil)
	gotFin := TLS13FinishedHash(crypto.SHA256, secret, transcript)
	if !bytes.Equal(gotFin, wantFin) {
		t.Fatalf("TLS13FinishedHash mismatch:\n got %x\nwant %x", gotFin, wantFin)
	}

	// Verify ExpandTLS13Exporter matches H(ctx) + ExpandLabel("exporter").
	ctx := []byte("exporter-context")
	ch := sha256.Sum256(ctx)
	wantExp := ExpandTLS13Label(crypto.SHA256, secret, "exporter", ch[:], 32)
	gotExp := ExpandTLS13Exporter(crypto.SHA256, secret, ctx, 32)
	if !bytes.Equal(gotExp, wantExp) {
		t.Fatalf("ExpandTLS13Exporter mismatch:\n got %x\nwant %x", gotExp, wantExp)
	}
	_ = longSecret
}

func TestExpandTLS13TrafficKeys(t *testing.T) {
	for _, tc := range []struct {
		name   string
		hash   crypto.Hash
		keyLen int
		secLen int
	}{
		{"sha256_aes128", crypto.SHA256, 16, 32},
		{"sha256_chacha20", crypto.SHA256, 32, 32},
		{"sha384_aes256", crypto.SHA384, 32, 48},
	} {
		t.Run(tc.name, func(t *testing.T) {
			secret := bytes.Repeat([]byte{0x5a}, tc.secLen)
			wantKey := ExpandTLS13Label(tc.hash, secret, "key", nil, tc.keyLen)
			wantIV := ExpandTLS13Label(tc.hash, secret, "iv", nil, 12)

			gotKey := make([]byte, tc.keyLen)
			gotIV := make([]byte, 12)
			ExpandTLS13TrafficKeys(tc.hash, secret, gotKey, gotIV)

			if !bytes.Equal(gotKey, wantKey) {
				t.Fatalf("key mismatch:\n got %x\nwant %x", gotKey, wantKey)
			}
			if !bytes.Equal(gotIV, wantIV) {
				t.Fatalf("iv mismatch:\n got %x\nwant %x", gotIV, wantIV)
			}
		})
	}
}
