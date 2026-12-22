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
	emptyHash := sha256.Sum256(nil)
	if allocs := testing.AllocsPerRun(50, func() {
		_, _, _ = DeriveTLS13HandshakeSecrets(crypto.SHA256, nil, secret, secret, emptyHash[:], transcript)
	}); allocs > 3 {
		t.Errorf("DeriveTLS13HandshakeSecrets(no-PSK) allocs = %.1f, want <= 3", allocs)
	}
	if allocs := testing.AllocsPerRun(50, func() {
		_, _, _ = DeriveTLS13HandshakeSecrets(crypto.SHA256, secret, nil, secret, emptyHash[:], transcript)
	}); allocs > 3 {
		t.Errorf("DeriveTLS13HandshakeSecrets(PSK) allocs = %.1f, want <= 3", allocs)
	}
	if allocs := testing.AllocsPerRun(50, func() {
		_, _, _ = ExpandTLS13ThreeLabelsFromTranscript(crypto.SHA256, secret, "c ap traffic", "s ap traffic", "exp master", transcript)
	}); allocs > 3 {
		t.Errorf("ExpandTLS13ThreeLabelsFromTranscript allocs = %.1f, want <= 3", allocs)
	}
	if allocs := testing.AllocsPerRun(50, func() {
		var out [48]byte
		var seed [64]byte
		TLS12PHashLabel(crypto.SHA256, out[:], secret, "master secret", seed[:])
	}); allocs > 0 {
		t.Errorf("TLS12PHashLabel allocs = %.1f, want 0", allocs)
	}
	if allocs := testing.AllocsPerRun(50, func() {
		var dst [32]byte
		var sid [10]byte
		var ikm [32]byte
		_ = HPKELabeledExtractInto(crypto.SHA256, dst[:0], sid[:], nil, "secret", ikm[:])
	}); allocs > 0 {
		t.Errorf("HPKELabeledExtractInto allocs = %.1f, want 0", allocs)
	}
	if allocs := testing.AllocsPerRun(50, func() {
		var dst [32]byte
		var sid [10]byte
		var ctx [65]byte
		_ = HPKELabeledExpandInto(crypto.SHA256, dst[:], sid[:], secret, "key", ctx[:], 16)
	}); allocs > 0 {
		t.Errorf("HPKELabeledExpandInto allocs = %.1f, want 0", allocs)
	}
	if allocs := testing.AllocsPerRun(50, func() {
		var mac [48]byte
		_ = TLS13FinishedHashInto(crypto.SHA256, mac[:0], secret, transcript)
	}); allocs > 0 {
		t.Errorf("TLS13FinishedHashInto allocs = %.1f, want 0", allocs)
	}
}
