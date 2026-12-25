// Copyright 2009 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package tls

import (
	"crypto"
	"crypto/hmac"
	"crypto/md5"
	"crypto/sha1"
	"errors"
	"fmt"
	"hash"

	"github.com/refraction-networking/utls/internal/hkdf"
	"github.com/refraction-networking/utls/internal/tls12"
)

type prfFunc func(secret []byte, label string, seed []byte, keyLen int) []byte

// Split a premaster secret in two as specified in RFC 4346, Section 5.
func splitPreMasterSecret(secret []byte) (s1, s2 []byte) {
	s1 = secret[0 : (len(secret)+1)/2]
	s2 = secret[len(secret)/2:]
	return
}

// pHash implements the P_hash function, as defined in RFC 4346, Section 5.
func pHash(result, secret, seed []byte, hash func() hash.Hash) {
	h := hmac.New(hash, secret)
	h.Write(seed)
	a := h.Sum(nil)

	j := 0
	for j < len(result) {
		h.Reset()
		h.Write(a)
		h.Write(seed)
		b := h.Sum(nil)
		copy(result[j:], b)
		j += len(b)

		h.Reset()
		h.Write(a)
		a = h.Sum(nil)
	}
}

// prf10 implements the TLS 1.0 pseudo-random function, as defined in RFC 2246, Section 5.
func prf10(secret []byte, label string, seed []byte, keyLen int) []byte {
	result := make([]byte, keyLen)
	hashSHA1 := sha1.New
	hashMD5 := md5.New

	labelAndSeed := hkdf.GetBufOrMake(len(label) + len(seed))
	defer func() {
		clear(labelAndSeed)
		hkdf.PutBufIfSet(labelAndSeed)
	}()
	copy(labelAndSeed, label)
	copy(labelAndSeed[len(label):], seed)

	s1, s2 := splitPreMasterSecret(secret)
	pHash(result, s1, labelAndSeed, hashMD5)
	result2 := hkdf.GetBufOrMake(len(result))
	defer func() {
		clear(result2)
		hkdf.PutBufIfSet(result2)
	}()
	pHash(result2, s2, labelAndSeed, hashSHA1)

	for i, b := range result2 {
		result[i] ^= b
	}

	return result
}

// Static TLS 1.2 PRF helpers avoid allocating a closure on every prfAndHashForVersion call.
func prf12SHA256(secret []byte, label string, seed []byte, keyLen int) []byte {
	return tls12.PRFByHash(crypto.SHA256, secret, label, seed, keyLen)
}

func prf12SHA384(secret []byte, label string, seed []byte, keyLen int) []byte {
	return tls12.PRFByHash(crypto.SHA384, secret, label, seed, keyLen)
}

const (
	masterSecretLength   = 48 // Length of a master secret in TLS 1.1.
	finishedVerifyLength = 12 // Length of verify_data in a Finished message.
)

const masterSecretLabel = "master secret"
const extendedMasterSecretLabel = "extended master secret"
const keyExpansionLabel = "key expansion"
const clientFinishedLabel = "client finished"
const serverFinishedLabel = "server finished"

func prfAndHashForVersion(version uint16, suite *cipherSuite) (prfFunc, crypto.Hash) {
	switch version {
	case VersionTLS10, VersionTLS11:
		return prf10, crypto.Hash(0)
	case VersionTLS12:
		if suite.flags&suiteSHA384 != 0 {
			return prf12SHA384, crypto.SHA384
		}
		return prf12SHA256, crypto.SHA256
	default:
		panic("unknown version")
	}
}

func prfForVersion(version uint16, suite *cipherSuite) prfFunc {
	prf, _ := prfAndHashForVersion(version, suite)
	return prf
}

func evalPRF(version uint16, suite *cipherSuite, secret []byte, label string, seed []byte, keyLen int) []byte {
	switch version {
	case VersionTLS10, VersionTLS11:
		return prf10(secret, label, seed, keyLen)
	case VersionTLS12:
		if suite.flags&suiteSHA384 != 0 {
			return tls12.PRFByHash(crypto.SHA384, secret, label, seed, keyLen)
		}
		return tls12.PRFByHash(crypto.SHA256, secret, label, seed, keyLen)
	default:
		panic("unknown version")
	}
}

// masterFromPreMasterSecret generates the master secret from the pre-master
// secret. See RFC 5246, Section 8.1.
func masterFromPreMasterSecret(version uint16, suite *cipherSuite, preMasterSecret, clientRandom, serverRandom []byte) []byte {
	var seedBuf [64]byte
	var seed []byte
	if len(clientRandom)+len(serverRandom) <= len(seedBuf) {
		n := copy(seedBuf[:], clientRandom)
		n += copy(seedBuf[n:], serverRandom)
		seed = seedBuf[:n]
	} else {
		seed = make([]byte, 0, len(clientRandom)+len(serverRandom))
		seed = append(seed, clientRandom...)
		seed = append(seed, serverRandom...)
	}

	return evalPRF(version, suite, preMasterSecret, masterSecretLabel, seed, masterSecretLength)
}

// extMasterFromPreMasterSecret generates the extended master secret from the
// pre-master secret. See RFC 7627.
func extMasterFromPreMasterSecret(version uint16, suite *cipherSuite, preMasterSecret, transcript []byte) []byte {
	prf, hash := prfAndHashForVersion(version, suite)
	if version == VersionTLS12 {
		// Use the FIPS 140-3 module only for TLS 1.2 with EMS, which is the
		// only TLS 1.0-1.2 approved mode per IG D.Q.
		return tls12.MasterSecretByHash(hash, preMasterSecret, transcript)
	}
	return prf(preMasterSecret, extendedMasterSecretLabel, transcript, masterSecretLength)
}

// keysFromMasterSecret generates the connection keys from the master
// secret, given the lengths of the MAC key, cipher key and IV, as defined in
// RFC 2246, Section 6.3.
func keysFromMasterSecret(version uint16, suite *cipherSuite, masterSecret, clientRandom, serverRandom []byte, macLen, keyLen, ivLen int) (clientMAC, serverMAC, clientKey, serverKey, clientIV, serverIV []byte) {
	return keysFromMasterSecretInto(nil, version, suite, masterSecret, clientRandom, serverRandom, macLen, keyLen, ivLen)
}

// keysFromMasterSecretInto derives TLS 1.0–1.2 session keys into dst when
// large enough, avoiding heap allocation for key material and allowing the
// caller to clear the stack buffer immediately after cipher/AEAD construction.
func keysFromMasterSecretInto(dst []byte, version uint16, suite *cipherSuite, masterSecret, clientRandom, serverRandom []byte, macLen, keyLen, ivLen int) (clientMAC, serverMAC, clientKey, serverKey, clientIV, serverIV []byte) {
	var seedBuf [64]byte
	var seed []byte
	if len(serverRandom)+len(clientRandom) <= len(seedBuf) {
		n := copy(seedBuf[:], serverRandom)
		n += copy(seedBuf[n:], clientRandom)
		seed = seedBuf[:n]
	} else {
		seed = make([]byte, 0, len(serverRandom)+len(clientRandom))
		seed = append(seed, serverRandom...)
		seed = append(seed, clientRandom...)
	}

	n := 2*macLen + 2*keyLen + 2*ivLen
	var keyMaterial []byte
	if version >= VersionTLS12 && len(dst) >= n {
		_, hash := prfAndHashForVersion(version, suite)
		keyMaterial = tls12.PRFByHashInto(hash, dst[:n], masterSecret, string(keyExpansionLabel), seed)
	} else {
		keyMaterial = evalPRF(version, suite, masterSecret, keyExpansionLabel, seed, n)
	}
	clientMAC = keyMaterial[:macLen]
	keyMaterial = keyMaterial[macLen:]
	serverMAC = keyMaterial[:macLen]
	keyMaterial = keyMaterial[macLen:]
	clientKey = keyMaterial[:keyLen]
	keyMaterial = keyMaterial[keyLen:]
	serverKey = keyMaterial[:keyLen]
	keyMaterial = keyMaterial[keyLen:]
	clientIV = keyMaterial[:ivLen]
	keyMaterial = keyMaterial[ivLen:]
	serverIV = keyMaterial[:ivLen]
	return
}

func newFinishedHash(version uint16, cipherSuite *cipherSuite) finishedHash {
	var buffer []byte
	if version >= VersionTLS12 {
		buffer = []byte{}
	}

	prf, hash := prfAndHashForVersion(version, cipherSuite)
	if hash != 0 {
		// TLS 1.2 only ever reads h.client; avoid maintaining and hashing a duplicate h.server.
		return finishedHash{hash.New(), nil, nil, nil, buffer, version, hash, prf, false}
	}

	return finishedHash{sha1.New(), sha1.New(), md5.New(), md5.New(), buffer, version, 0, prf, false}
}

func newPooledFinishedHash(version uint16, cipherSuite *cipherSuite) finishedHash {
	var buffer []byte
	if version >= VersionTLS12 {
		buffer = []byte{}
	}

	prf, hash := prfAndHashForVersion(version, cipherSuite)
	if hash != 0 {
		return finishedHash{PooledHashNew(hash), nil, nil, nil, buffer, version, hash, prf, true}
	}

	return finishedHash{sha1.New(), sha1.New(), md5.New(), md5.New(), buffer, version, 0, prf, false}
}

func (h *finishedHash) release() {
	if h.pooled && h.client != nil {
		PooledHashPut(h.client)
		h.client = nil
		h.pooled = false
	}
}

// A finishedHash calculates the hash of a set of handshake messages suitable
// for including in a Finished message.
type finishedHash struct {
	client hash.Hash
	server hash.Hash

	// Prior to TLS 1.2, an additional MD5 hash is required.
	clientMD5 hash.Hash
	serverMD5 hash.Hash

	// In TLS 1.2, a full buffer is sadly required.
	buffer []byte

	version uint16
	hash    crypto.Hash
	prf     prfFunc
	pooled  bool
}

func (h *finishedHash) Write(msg []byte) (n int, err error) {
	h.client.Write(msg)
	if h.server != nil && h.server != h.client {
		h.server.Write(msg)
	}

	if h.version < VersionTLS12 {
		h.clientMD5.Write(msg)
		h.serverMD5.Write(msg)
	}

	if h.buffer != nil {
		h.buffer = append(h.buffer, msg...)
	}

	return len(msg), nil
}

func (h finishedHash) Sum() []byte {
	if h.version >= VersionTLS12 {
		return h.client.Sum(nil)
	}

	out := make([]byte, 0, md5.Size+sha1.Size)
	out = h.clientMD5.Sum(out)
	return h.client.Sum(out)
}

func (h finishedHash) appendSum(dst []byte) []byte {
	if h.version >= VersionTLS12 {
		return h.client.Sum(dst)
	}
	dst = h.clientMD5.Sum(dst)
	return h.client.Sum(dst)
}

// clientSumInto writes the contents of the verify_data member of a client's
// Finished message into dst (len == finishedVerifyLength), avoiding heap allocs.
func (h finishedHash) clientSumInto(dst, masterSecret []byte) []byte {
	sumBuf := digest64Pool.Get().(*[64]byte)
	sum := h.appendSum(sumBuf[:0])
	var out []byte
	if h.hash != 0 {
		out = tls12.PRFByHashInto(h.hash, dst[:finishedVerifyLength], masterSecret, clientFinishedLabel, sum)
	} else {
		out = h.prf(masterSecret, clientFinishedLabel, sum, finishedVerifyLength)
		copy(dst[:finishedVerifyLength], out)
		out = dst[:finishedVerifyLength]
	}
	digest64Pool.Put(sumBuf)
	return out
}

// clientSum returns the contents of the verify_data member of a client's
// Finished message.
func (h finishedHash) clientSum(masterSecret []byte) []byte {
	var buf [finishedVerifyLength]byte
	out := make([]byte, finishedVerifyLength)
	copy(out, h.clientSumInto(buf[:], masterSecret))
	return out
}

// serverSumInto writes the contents of the verify_data member of a server's
// Finished message into dst (len == finishedVerifyLength), avoiding heap allocs.
func (h finishedHash) serverSumInto(dst, masterSecret []byte) []byte {
	sumBuf := digest64Pool.Get().(*[64]byte)
	sum := h.appendSum(sumBuf[:0])
	var out []byte
	if h.hash != 0 {
		out = tls12.PRFByHashInto(h.hash, dst[:finishedVerifyLength], masterSecret, serverFinishedLabel, sum)
	} else {
		out = h.prf(masterSecret, serverFinishedLabel, sum, finishedVerifyLength)
		copy(dst[:finishedVerifyLength], out)
		out = dst[:finishedVerifyLength]
	}
	digest64Pool.Put(sumBuf)
	return out
}

// serverSum returns the contents of the verify_data member of a server's
// Finished message.
func (h finishedHash) serverSum(masterSecret []byte) []byte {
	var buf [finishedVerifyLength]byte
	out := make([]byte, finishedVerifyLength)
	copy(out, h.serverSumInto(buf[:], masterSecret))
	return out
}

// hashForClientCertificate returns the handshake messages so far, pre-hashed if
// necessary, suitable for signing by a TLS client certificate.
func (h finishedHash) hashForClientCertificate(sigType uint8, hashAlg crypto.Hash) []byte {
	if (h.version >= VersionTLS12 || sigType == signatureEd25519) && h.buffer == nil {
		panic("tls: handshake hash for a client certificate requested after discarding the handshake buffer")
	}

	if sigType == signatureEd25519 {
		return h.buffer
	}

	if h.version >= VersionTLS12 {
		hash := PooledHashNew(hashAlg)
		defer PooledHashPut(hash)
		hash.Write(h.buffer)
		return hash.Sum(nil)
	}

	if sigType == signatureECDSA {
		return h.server.Sum(nil)
	}

	return h.Sum()
}

// discardHandshakeBuffer is called when there is no more need to
// buffer the entirety of the handshake messages.
func (h *finishedHash) discardHandshakeBuffer() {
	h.buffer = nil
}

// noEKMBecauseRenegotiation is used as a value of
// ConnectionState.ekm when renegotiation is enabled and thus
// we wish to fail all key-material export requests.
func noEKMBecauseRenegotiation(label string, context []byte, length int) ([]byte, error) {
	return nil, errors.New("crypto/tls: ExportKeyingMaterial is unavailable when renegotiation is enabled")
}

// noEKMBecauseNoEMS is used as a value of ConnectionState.ekm when Extended
// Master Secret is not negotiated and thus we wish to fail all key-material
// export requests.
func noEKMBecauseNoEMS(label string, context []byte, length int) ([]byte, error) {
	return nil, errors.New("crypto/tls: ExportKeyingMaterial is unavailable when neither TLS 1.3 nor Extended Master Secret are negotiated; override with GODEBUG=tlsunsafeekm=1")
}

// ekmFromMasterSecret generates exported keying material as defined in RFC 5705.
func ekmFromMasterSecret(version uint16, suite *cipherSuite, masterSecret, clientRandom, serverRandom []byte) func(string, []byte, int) ([]byte, error) {
	return func(label string, context []byte, length int) ([]byte, error) {
		switch label {
		case "client finished", "server finished", "master secret", "key expansion":
			// These values are reserved and may not be used.
			return nil, fmt.Errorf("crypto/tls: reserved ExportKeyingMaterial label: %s", label)
		}
		if length < 0 {
			return nil, errors.New("crypto/tls: negative ExportKeyingMaterial length")
		}
		if context != nil && len(context) >= 1<<16 {
			return nil, fmt.Errorf("crypto/tls: ExportKeyingMaterial context too long")
		}

		seedLen := len(serverRandom) + len(clientRandom)
		if context != nil {
			seedLen += 2 + len(context)
		}
		seedBuf := hkdf.GetBufOrMake(seedLen)
		defer hkdf.PutBufIfSet(seedBuf)
		seed := seedBuf[:0]

		seed = append(seed, clientRandom...)
		seed = append(seed, serverRandom...)

		if context != nil {
			seed = append(seed, byte(len(context)>>8), byte(len(context)))
			seed = append(seed, context...)
		}

		return prfForVersion(version, suite)(masterSecret, label, seed, length), nil
	}
}
