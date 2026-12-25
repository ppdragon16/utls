// Copyright 2024 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package tls12

import (
	"crypto"
	"crypto/hmac"
	"hash"

	"github.com/refraction-networking/utls/internal/hkdf"
)

// PRF implements the TLS 1.2 pseudo-random function, as defined in RFC 5246,
// Section 5 and allowed by SP 800-135, Revision 1, Section 4.2.2.
func PRF(hash func() hash.Hash, secret []byte, label string, seed []byte, keyLen int) []byte {
	labelAndSeed := hkdf.GetBufOrMake(len(label) + len(seed))
	defer func() {
		clear(labelAndSeed)
		hkdf.PutBufIfSet(labelAndSeed)
	}()
	copy(labelAndSeed, label)
	copy(labelAndSeed[len(label):], seed)

	result := make([]byte, keyLen)
	pHash(hash, result, secret, labelAndSeed)
	return result
}

// PRFByHashInto writes the TLS 1.2 PRF output directly into dst (len(dst) bytes)
// using a pooled hkdfState when h is SHA-256 or SHA-384 (0 heap allocations).
func PRFByHashInto(h crypto.Hash, dst, secret []byte, label string, seed []byte) []byte {
	if h != crypto.SHA256 && h != crypto.SHA384 {
		out := PRF(h.New, secret, label, seed, len(dst))
		copy(dst, out)
		return dst
	}
	hkdf.TLS12PHashLabel(h, dst, secret, label, seed)
	return dst
}

// PRFByHash implements the TLS 1.2 PRF using a pooled hkdfState when h is
// SHA-256 or SHA-384, eliminating per-call hmac.New/hash and labelAndSeed allocations.
func PRFByHash(h crypto.Hash, secret []byte, label string, seed []byte, keyLen int) []byte {
	return PRFByHashInto(h, make([]byte, keyLen), secret, label, seed)
}

// pHash implements the P_hash function, as defined in RFC 5246, Section 5.
func pHash(hash func() hash.Hash, result, secret, seed []byte) {
	h := hmac.New(hash, secret)
	h.Write(seed)
	a := h.Sum(nil)

	for len(result) > 0 {
		h.Reset()
		h.Write(a)
		h.Write(seed)
		b := h.Sum(nil)
		n := copy(result, b)
		result = result[n:]

		h.Reset()
		h.Write(a)
		a = h.Sum(nil)
	}
}

const masterSecretLength = 48
const extendedMasterSecretLabel = "extended master secret"

// MasterSecret implements the TLS 1.2 extended master secret derivation, as
// defined in RFC 7627 and allowed by SP 800-135, Revision 1, Section 4.2.2.
func MasterSecret(hash func() hash.Hash, preMasterSecret, transcript []byte) []byte {
	// [uTLS SECTION BEGIN]
	// "The TLS 1.2 KDF is an approved KDF when the following conditions are
	// satisfied: [...] (3) P_HASH uses either SHA-256, SHA-384 or SHA-512."
	// h := hash()
	// switch any(h).(type) {
	// case *sha256.Digest:
	// 	if h.Size() != 32 {
	// 		fips140.RecordNonApproved()
	// 	}
	// case *sha512.Digest:
	// 	if h.Size() != 46 && h.Size() != 64 {
	// 		fips140.RecordNonApproved()
	// 	}
	// default:
	// 	fips140.RecordNonApproved()
	// }
	// [uTLS SECTION END]

	return PRF(hash, preMasterSecret, extendedMasterSecretLabel, transcript, masterSecretLength)
}

// MasterSecretByHash is like MasterSecret but uses the pooled PRFByHash path
// for SHA-256 and SHA-384.
func MasterSecretByHash(h crypto.Hash, preMasterSecret, transcript []byte) []byte {
	return PRFByHash(h, preMasterSecret, extendedMasterSecretLabel, transcript, masterSecretLength)
}
