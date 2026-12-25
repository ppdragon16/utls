// Copyright 2024 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

// Package tls13 implements the TLS 1.3 Key Schedule as specified in RFC 8446,
// Section 7.1 and allowed by FIPS 140-3 IG 2.4.B Resolution 7.
package tls13

import (
	"crypto"
	fips140 "hash"

	"github.com/refraction-networking/utls/internal/hkdf"
)

// GetBuffer, if non-nil, is used instead of make([]byte, size) for temporary
// scratch buffers within this package. Set via the parent tls package's
// SetBufferPool.
var GetBuffer func(int) []byte

// PutBuffer, if non-nil, returns a scratch buffer obtained via GetBuffer.
var PutBuffer func([]byte)

// We don't set the service indicator in this package but we delegate that to
// the underlying functions because the TLS 1.3 KDF does not have a standard of
// its own.

// ExpandLabel implements HKDF-Expand-Label from RFC 8446, Section 7.1.
func ExpandLabel(hash crypto.Hash, secret []byte, label string, context []byte, length int) []byte {
	return hkdf.ExpandTLS13Label(hash, secret, label, context, length)
}

func extract(hash crypto.Hash, newSecret, currentSecret []byte) []byte {
	if newSecret == nil {
		newSecret = hkdf.ZeroHashLen(hash)
	}
	return hkdf.Extract(hash, newSecret, currentSecret)
}

// emptySHA256 is SHA-256(""), the hash of the empty string.
var emptySHA256 = [32]byte{
	0xe3, 0xb0, 0xc4, 0x42, 0x98, 0xfc, 0x1c, 0x14,
	0x9a, 0xfb, 0xf4, 0xc8, 0x99, 0x6f, 0xb9, 0x24,
	0x27, 0xae, 0x41, 0xe4, 0x64, 0x9b, 0x93, 0x4c,
	0xa4, 0x95, 0x99, 0x1b, 0x78, 0x52, 0xb8, 0x55,
}

// emptySHA384 is SHA-384(""), the hash of the empty string.
var emptySHA384 = [48]byte{
	0x38, 0xb0, 0x60, 0xa7, 0x51, 0xac, 0x96, 0x38,
	0x4c, 0xd9, 0x32, 0x7e, 0xb1, 0xb1, 0xe3, 0x6a,
	0x21, 0xfd, 0xb7, 0x11, 0x14, 0xbe, 0x07, 0x43,
	0x4c, 0x0c, 0xc7, 0xbf, 0x63, 0xf6, 0xe1, 0xda,
	0x27, 0x4e, 0xde, 0xbf, 0xe7, 0x6f, 0x65, 0xfb,
	0xd5, 0x1a, 0xd2, 0xf1, 0x48, 0x98, 0xb9, 0x5b,
}

// emptyHash returns the digest of the empty string for the given hash function.
// The returned slice aliases a global read-only array — do not modify it.
func emptyHash(h crypto.Hash) []byte {
	switch h {
	case crypto.SHA256:
		return emptySHA256[:]
	case crypto.SHA384:
		return emptySHA384[:]
	default:
		panic("tls13: unsupported hash")
	}
}

func deriveSecret(hash crypto.Hash, secret []byte, label string, transcript fips140.Hash) []byte {
	if transcript == nil {
		return hkdf.ExpandTLS13Label(hash, secret, label, emptyHash(hash), hash.Size())
	}
	return hkdf.ExpandTLS13LabelFromTranscript(hash, secret, label, transcript, transcript.Size())
}

const (
	resumptionBinderLabel         = "res binder"
	clientEarlyTrafficLabel       = "c e traffic"
	clientHandshakeTrafficLabel   = "c hs traffic"
	serverHandshakeTrafficLabel   = "s hs traffic"
	clientApplicationTrafficLabel = "c ap traffic"
	serverApplicationTrafficLabel = "s ap traffic"
	earlyExporterLabel            = "e exp master"
	exporterLabel                 = "exp master"
	resumptionLabel               = "res master"
)

// Precomputed non-PSK early secrets and their "derived" values per RFC 8446 Section 7.1:
//   earlySecret = HKDF-Extract(0^L, 0^L)
//   derived     = Derive-Secret(earlySecret, "derived", "")
var (
	noPSKEarlySecretSHA256 = [32]byte{
		0x33, 0xad, 0x0a, 0x1c, 0x60, 0x7e, 0xc0, 0x3b,
		0x09, 0xe6, 0xcd, 0x98, 0x93, 0x68, 0x0c, 0xe2,
		0x10, 0xad, 0xf3, 0x00, 0xaa, 0x1f, 0x26, 0x60,
		0xe1, 0xb2, 0x2e, 0x10, 0xf1, 0x70, 0xf9, 0x2a,
	}
	noPSKEarlyDerivedSHA256 = [32]byte{
		0x6f, 0x26, 0x15, 0xa1, 0x08, 0xc7, 0x02, 0xc5,
		0x67, 0x8f, 0x54, 0xfc, 0x9d, 0xba, 0xb6, 0x97,
		0x16, 0xc0, 0x76, 0x18, 0x9c, 0x48, 0x25, 0x0c,
		0xeb, 0xea, 0xc3, 0x57, 0x6c, 0x36, 0x11, 0xba,
	}
	noPSKEarlySecretSHA384 = [48]byte{
		0x7e, 0xe8, 0x20, 0x6f, 0x55, 0x70, 0x02, 0x3e,
		0x6d, 0xc7, 0x51, 0x9e, 0xb1, 0x07, 0x3b, 0xc4,
		0xe7, 0x91, 0xad, 0x37, 0xb5, 0xc3, 0x82, 0xaa,
		0x10, 0xba, 0x18, 0xe2, 0x35, 0x7e, 0x71, 0x69,
		0x71, 0xf9, 0x36, 0x2f, 0x2c, 0x2f, 0xe2, 0xa7,
		0x6b, 0xfd, 0x78, 0xdf, 0xec, 0x4e, 0xa9, 0xb5,
	}
	noPSKEarlyDerivedSHA384 = [48]byte{
		0x15, 0x91, 0xda, 0xc5, 0xcb, 0xbf, 0x03, 0x30,
		0xa4, 0xa8, 0x4d, 0xe9, 0xc7, 0x53, 0x33, 0x0e,
		0x92, 0xd0, 0x1f, 0x0a, 0x88, 0x21, 0x4b, 0x44,
		0x64, 0x97, 0x2f, 0xd6, 0x68, 0x04, 0x9e, 0x93,
		0xe5, 0x2f, 0x2b, 0x16, 0xfa, 0xd9, 0x22, 0xfd,
		0xc0, 0x58, 0x44, 0x78, 0x42, 0x8f, 0x28, 0x2b,
	}

	noPSKEarlySecretObjSHA256 = EarlySecret{
		secret:  noPSKEarlySecretSHA256[:32:32],
		derived: noPSKEarlyDerivedSHA256[:32:32],
		hash:    crypto.SHA256,
	}
	noPSKEarlySecretObjSHA384 = EarlySecret{
		secret:  noPSKEarlySecretSHA384[:48:48],
		derived: noPSKEarlyDerivedSHA384[:48:48],
		hash:    crypto.SHA384,
	}
)

type EarlySecret struct {
	secret  []byte
	derived []byte // precomputed Derive-Secret(secret, "derived", "") for non-PSK; nil otherwise
	hash    crypto.Hash
}

func NewEarlySecret(hash crypto.Hash, psk []byte) *EarlySecret {
	if psk == nil {
		switch hash {
		case crypto.SHA256:
			return &noPSKEarlySecretObjSHA256
		case crypto.SHA384:
			return &noPSKEarlySecretObjSHA384
		default:
			panic("tls13: unsupported hash")
		}
	}
	return &EarlySecret{
		secret: extract(hash, psk, nil),
		hash:   hash,
	}
}

func (s *EarlySecret) ResumptionBinderKey() []byte {
	return deriveSecret(s.hash, s.secret, resumptionBinderLabel, nil)
}

// ClientEarlyTrafficSecret derives the client_early_traffic_secret from the
// early secret and the transcript up to the ClientHello.
func (s *EarlySecret) ClientEarlyTrafficSecret(transcript fips140.Hash) []byte {
	return deriveSecret(s.hash, s.secret, clientEarlyTrafficLabel, transcript)
}

type HandshakeSecret struct {
	secret []byte
	hash   crypto.Hash
}

func (s *EarlySecret) HandshakeSecret(sharedSecret []byte) *HandshakeSecret {
	derived := s.derived
	if derived == nil {
		derived = deriveSecret(s.hash, s.secret, "derived", nil)
	}
	return &HandshakeSecret{
		secret: extract(s.hash, sharedSecret, derived),
		hash:   s.hash,
	}
}

// DeriveHandshakeSecrets derives client_handshake_traffic_secret,
// server_handshake_traffic_secret, and MasterSecret from the early secret,
// sharedSecret, and transcript up to ServerHello in a single pooled HKDF
// state checkout and a single transcript.Sum() call.
func (s *EarlySecret) DeriveHandshakeSecrets(sharedSecret []byte, transcript fips140.Hash) (clientSecret, serverSecret []byte, masterSecret *MasterSecret) {
	cSec, sSec, mSec := hkdf.DeriveTLS13HandshakeSecrets(
		s.hash, s.secret, s.derived, sharedSecret, emptyHash(s.hash), transcript,
	)
	return cSec, sSec, &MasterSecret{
		secret: mSec,
		hash:   s.hash,
	}
}

// ClientHandshakeTrafficSecret derives the client_handshake_traffic_secret from
// the handshake secret and the transcript up to the ServerHello.
func (s *HandshakeSecret) ClientHandshakeTrafficSecret(transcript fips140.Hash) []byte {
	return deriveSecret(s.hash, s.secret, clientHandshakeTrafficLabel, transcript)
}

// ServerHandshakeTrafficSecret derives the server_handshake_traffic_secret from
// the handshake secret and the transcript up to the ServerHello.
func (s *HandshakeSecret) ServerHandshakeTrafficSecret(transcript fips140.Hash) []byte {
	return deriveSecret(s.hash, s.secret, serverHandshakeTrafficLabel, transcript)
}

type MasterSecret struct {
	secret []byte
	hash   crypto.Hash
}

func (s *HandshakeSecret) MasterSecret() *MasterSecret {
	derived := deriveSecret(s.hash, s.secret, "derived", nil)
	return &MasterSecret{
		secret: extract(s.hash, nil, derived),
		hash:   s.hash,
	}
}

// ClientApplicationTrafficSecret derives the client_application_traffic_secret_0
// from the master secret and the transcript up to the server Finished.
func (s *MasterSecret) ClientApplicationTrafficSecret(transcript fips140.Hash) []byte {
	return deriveSecret(s.hash, s.secret, clientApplicationTrafficLabel, transcript)
}

// ServerApplicationTrafficSecret derives the server_application_traffic_secret_0
// from the master secret and the transcript up to the server Finished.
func (s *MasterSecret) ServerApplicationTrafficSecret(transcript fips140.Hash) []byte {
	return deriveSecret(s.hash, s.secret, serverApplicationTrafficLabel, transcript)
}

// ResumptionMasterSecret derives the resumption_master_secret from the master secret
// and the transcript up to the client Finished.
func (s *MasterSecret) ResumptionMasterSecret(transcript fips140.Hash) []byte {
	return deriveSecret(s.hash, s.secret, resumptionLabel, transcript)
}

type ExporterMasterSecret struct {
	secret []byte
	hash   crypto.Hash
}

// ApplicationAndExporterSecrets derives client_application_traffic_secret_0,
// server_application_traffic_secret_0, and exporter_master_secret from the
// master secret and the transcript up to the server Finished in a single
// pooled HKDF state checkout, one HMAC key schedule initialization, and one
// transcript.Sum() call.
func (s *MasterSecret) ApplicationAndExporterSecrets(transcript fips140.Hash) (clientSecret, serverSecret []byte, expMasterSecret *ExporterMasterSecret) {
	cSec, sSec, eSec := hkdf.ExpandTLS13ThreeLabelsFromTranscript(
		s.hash, s.secret,
		clientApplicationTrafficLabel, serverApplicationTrafficLabel, exporterLabel,
		transcript,
	)
	return cSec, sSec, &ExporterMasterSecret{
		secret: eSec,
		hash:   s.hash,
	}
}

// ExporterMasterSecret derives the exporter_master_secret from the master secret
// and the transcript up to the server Finished.
func (s *MasterSecret) ExporterMasterSecret(transcript fips140.Hash) *ExporterMasterSecret {
	return &ExporterMasterSecret{
		secret: deriveSecret(s.hash, s.secret, exporterLabel, transcript),
		hash:   s.hash,
	}
}

// EarlyExporterMasterSecret derives the exporter_master_secret from the early secret
// and the transcript up to the ClientHello.
func (s *EarlySecret) EarlyExporterMasterSecret(transcript fips140.Hash) *ExporterMasterSecret {
	return &ExporterMasterSecret{
		secret: deriveSecret(s.hash, s.secret, earlyExporterLabel, transcript),
		hash:   s.hash,
	}
}

func (s *ExporterMasterSecret) Exporter(label string, context []byte, length int) []byte {
	var secretBuf [48]byte
	defer clear(secretBuf[:])
	secret := hkdf.ExpandTLS13LabelInto(s.hash, secretBuf[:s.hash.Size()], s.secret, label, emptyHash(s.hash))
	return hkdf.ExpandTLS13Exporter(s.hash, secret, context, length)
}

func TestingOnlyExporterSecret(s *ExporterMasterSecret) []byte {
	return s.secret
}
