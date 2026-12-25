// Copyright 2018 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package tls

import (
	"crypto/ecdh"
	"crypto/mlkem"
	"errors"
	"hash"
	"io"

	"github.com/refraction-networking/utls/internal/hkdf"
	"github.com/refraction-networking/utls/internal/tls13"
)

// This file contains the functions necessary to compute the TLS 1.3 key
// schedule. See RFC 8446, Section 7.

// nextTrafficSecret generates the next traffic secret, given the current one,
// according to RFC 8446, Section 7.2.
func (c *cipherSuiteTLS13) nextTrafficSecret(trafficSecret []byte) []byte {
	return tls13.ExpandLabel(c.hash, trafficSecret, "traffic upd", nil, c.hash.Size())
}

// trafficKey generates traffic keys according to RFC 8446, Section 7.3.
func (c *cipherSuiteTLS13) trafficKey(trafficSecret []byte) (key, iv []byte) {
	buf := make([]byte, c.keyLen+aeadNonceLength)
	key = buf[:c.keyLen:c.keyLen]
	iv = buf[c.keyLen:]
	hkdf.ExpandTLS13TrafficKeys(c.hash, trafficSecret, key, iv)
	return key, iv
}

// newAEAD derives the TLS 1.3 traffic key and IV onto the stack, constructs the
// AEAD directly, and scrubs the stack key material before returning.
func (c *cipherSuiteTLS13) newAEAD(trafficSecret []byte) aead {
	var keyIV [32 + aeadNonceLength]byte
	key := keyIV[:c.keyLen:c.keyLen]
	iv := keyIV[c.keyLen : c.keyLen+aeadNonceLength : c.keyLen+aeadNonceLength]
	hkdf.ExpandTLS13TrafficKeys(c.hash, trafficSecret, key, iv)
	var ret aead
	switch c.id {
	case TLS_AES_128_GCM_SHA256, TLS_AES_256_GCM_SHA384:
		ret = aeadAESGCMTLS13(key, iv)
	case TLS_CHACHA20_POLY1305_SHA256:
		ret = aeadChaCha20Poly1305(key, iv)
	default:
		ret = c.aead(key, iv)
	}
	clear(keyIV[:c.keyLen+aeadNonceLength])
	return ret
}

// finishedHash generates the Finished verify_data or PskBinderEntry according
// to RFC 8446, Section 4.4.4. See sections 4.4 and 4.2.11.2 for the baseKey
// selection.
func (c *cipherSuiteTLS13) finishedHash(baseKey []byte, transcript hash.Hash) []byte {
	return hkdf.TLS13FinishedHash(c.hash, baseKey, transcript)
}

// exportKeyingMaterial implements RFC5705 exporters for TLS 1.3 according to
// RFC 8446, Section 7.5.
func (c *cipherSuiteTLS13) exportKeyingMaterial(s *tls13.MasterSecret, transcript hash.Hash) func(string, []byte, int) ([]byte, error) {
	return c.exportKeyingMaterialFromSecret(s.ExporterMasterSecret(transcript))
}

// exportKeyingMaterialFromSecret wraps an already-derived ExporterMasterSecret
// into a connection EKM closure without retaining the MasterSecret.
func (c *cipherSuiteTLS13) exportKeyingMaterialFromSecret(expMasterSecret *tls13.ExporterMasterSecret) func(string, []byte, int) ([]byte, error) {
	return func(label string, context []byte, length int) ([]byte, error) {
		if length < 0 || length > 255*c.hash.Size() {
			return nil, errors.New("crypto/tls: ExportKeyingMaterial length out of range")
		}
		if len("tls13 ")+len(label) > 255 {
			return nil, errors.New("crypto/tls: ExportKeyingMaterial label too long")
		}
		return expMasterSecret.Exporter(label, context, length), nil
	}
}

type hybridKeyShareKey struct {
	group CurveID
	mlkem *mlkem.DecapsulationKey768
	ecdhe *ecdh.PrivateKey
}

type keySharePrivateKeys struct {
	curveID    CurveID
	ecdhe      *ecdh.PrivateKey
	extraEcdhe []*ecdh.PrivateKey
	mlkemGroup CurveID
	mlkem      *mlkem.DecapsulationKey768
	mlkemEcdhe *ecdh.PrivateKey // [uTLS] seperate ecdhe key for pq keyshare in line with Chrome, instead of reusing ecdhe key like stdlib
	extraMlkem []hybridKeyShareKey
}

const x25519PublicKeySize = 32

// generateECDHEKey returns a PrivateKey that implements Diffie-Hellman
// according to RFC 8446, Section 4.2.8.2.
func generateECDHEKey(rand io.Reader, curveID CurveID) (*ecdh.PrivateKey, error) {
	curve, ok := curveForCurveID(curveID)
	if !ok {
		return nil, errors.New("tls: internal error: unsupported curve")
	}

	return curve.GenerateKey(rand)
}

func curveForCurveID(id CurveID) (ecdh.Curve, bool) {
	switch id {
	case X25519:
		return ecdh.X25519(), true
	case CurveP256:
		return ecdh.P256(), true
	case CurveP384:
		return ecdh.P384(), true
	case CurveP521:
		return ecdh.P521(), true
	default:
		return nil, false
	}
}

func curveIDForCurve(curve ecdh.Curve) (CurveID, bool) {
	switch curve {
	case ecdh.X25519():
		return X25519, true
	case ecdh.P256():
		return CurveP256, true
	case ecdh.P384():
		return CurveP384, true
	case ecdh.P521():
		return CurveP521, true
	default:
		return 0, false
	}
}
