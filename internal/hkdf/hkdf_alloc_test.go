//go:build !race

package hkdf

import (
	"bytes"
	"crypto"
	"crypto/sha256"
	"testing"
)

func TestHKDFAllocBudget(t *testing.T) {
	secret := bytes.Repeat([]byte{0x11}, 32)
	longSecret := bytes.Repeat([]byte{0x22}, 80)
	info := []byte("some-info-bytes")
	transcript := sha256.New()
	transcript.Write([]byte("client-hello-server-hello"))

	if allocs := testing.AllocsPerRun(50, func() { _ = Extract(crypto.SHA256, secret, nil) }); allocs > 1 {
		t.Errorf("Extract(nil salt) allocs = %.1f, want <= 1", allocs)
	}
	if allocs := testing.AllocsPerRun(50, func() { _ = Extract(crypto.SHA256, secret, longSecret) }); allocs > 1 {
		t.Errorf("Extract(long salt) allocs = %.1f, want <= 1", allocs)
	}
	if allocs := testing.AllocsPerRun(50, func() { _ = ExpandBytes(crypto.SHA256, secret, info, 32) }); allocs > 1 {
		t.Errorf("ExpandBytes allocs = %.1f, want <= 1", allocs)
	}
	if allocs := testing.AllocsPerRun(50, func() { _ = ExpandTLS13Label(crypto.SHA256, secret, "key", nil, 16) }); allocs > 1 {
		t.Errorf("ExpandTLS13Label allocs = %.1f, want <= 1", allocs)
	}
	if allocs := testing.AllocsPerRun(50, func() { _ = ExpandTLS13LabelFromTranscript(crypto.SHA256, secret, "c hs traffic", transcript, 32) }); allocs > 1 {
		t.Errorf("ExpandTLS13LabelFromTranscript allocs = %.1f, want <= 1", allocs)
	}
	if allocs := testing.AllocsPerRun(50, func() { _ = TLS13FinishedHash(crypto.SHA256, secret, transcript) }); allocs > 1 {
		t.Errorf("TLS13FinishedHash allocs = %.1f, want <= 1", allocs)
	}
}
