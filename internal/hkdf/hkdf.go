// Package hkdf implements HKDF (RFC 5869) with pooled per-hash state.
//
// Unlike crypto/hkdf, this implementation avoids internal heap allocations
// and buffer-pool lock traffic by pooling a single hkdfState (containing one
// reusable hash.Hash and fixed-size ipad/opad/digest/label buffers) per hash
// kind. The TLS 1.3 key schedule calls Extract/Expand ~16 times per handshake;
// each call now performs a single sync.Pool Get/Put and allocates only the
// returned key/secret slice.
package hkdf

import (
	"crypto"
	"crypto/sha256"
	"crypto/sha512"
	fips140 "hash"
	"sync"
	"unsafe"
)

// GetBuffer, if non-nil, is used instead of make([]byte, size) for temporary
// scratch buffers. Set via the parent tls package's SetBufferPool.
var GetBuffer func(int) []byte

// PutBuffer, if non-nil, returns a scratch buffer obtained via GetBuffer.
var PutBuffer func([]byte)

// hkdfState holds all scratch buffers and a single reusable hash.Hash needed
// for HMAC, HKDF-Extract, HKDF-Expand, and TLS 1.3 ExpandLabel. Because the
// struct is pooled on the heap, slicing its fields for hash.Hash interface
// calls never triggers escape allocations.
type hkdfState struct {
	h             fips140.Hash
	ipad          [128]byte
	opad          [128]byte
	ioBuf         [128]byte
	digest        [64]byte
	prev          [64]byte
	keyBuf        [64]byte
	scratch       [64]byte
	transcriptBuf [64]byte
	labelBuf      [516]byte // max TLS 1.3 HkdfLabel is 2 + 1 + 255 + 1 + 255 = 514 bytes
	ctr           [1]byte
}

// writeNoEscape feeds p into st.h via the pooled st.ioBuf so caller-provided
// stack slices never escape across the hash.Hash interface boundary.
func (st *hkdfState) writeNoEscape(p []byte) {
	for len(p) > 0 {
		n := copy(st.ioBuf[:], p)
		st.h.Write(st.ioBuf[:n])
		p = p[n:]
	}
}

// writeStringNoEscape feeds s into st.h via the pooled st.ioBuf without
// allocating a []byte(s) copy on the heap.
func (st *hkdfState) writeStringNoEscape(s string) {
	for len(s) > 0 {
		n := copy(st.ioBuf[:], s)
		st.h.Write(st.ioBuf[:n])
		s = s[n:]
	}
}

// Per-hash state pools: SHA-256 and SHA-384 are the only hashes used in TLS 1.3.
var (
	sha256StatePool = sync.Pool{New: func() any { return &hkdfState{h: sha256.New()} }}
	sha384StatePool = sync.Pool{New: func() any { return &hkdfState{h: sha512.New384()} }}
)

// zeroBuf is a static read-only zero buffer used for nil salt/IKM in HKDF-Extract.
var zeroBuf [64]byte

type hashKind uint8

const (
	hashSHA256 hashKind = iota // Size = 32, BlockSize = 64
	hashSHA384                 // Size = 48, BlockSize = 128
)

func (k hashKind) size() int {
	switch k {
	case hashSHA256:
		return 32
	case hashSHA384:
		return 48
	default:
		panic("hkdf: unknown hash kind")
	}
}

func (k hashKind) blockSize() int {
	switch k {
	case hashSHA256:
		return 64
	case hashSHA384:
		return 128
	default:
		panic("hkdf: unknown hash kind")
	}
}

// hashKindForHash maps crypto.Hash to the internal hashKind used by the pool.
func hashKindForHash(h crypto.Hash) hashKind {
	switch h {
	case crypto.SHA256:
		return hashSHA256
	case crypto.SHA384:
		return hashSHA384
	default:
		panic("hkdf: unsupported hash")
	}
}

func getState(k hashKind) *hkdfState {
	switch k {
	case hashSHA256:
		return sha256StatePool.Get().(*hkdfState)
	case hashSHA384:
		return sha384StatePool.Get().(*hkdfState)
	default:
		panic("hkdf: unknown hash kind")
	}
}

func putState(st *hkdfState, k hashKind) {
	blockSize := k.blockSize()
	hashLen := k.size()
	st.h.Reset()
	clear(st.ipad[:blockSize])
	clear(st.opad[:blockSize])
	clear(st.ioBuf[:])
	clear(st.digest[:hashLen])
	clear(st.prev[:hashLen])
	clear(st.keyBuf[:hashLen])
	clear(st.scratch[:hashLen])
	clear(st.transcriptBuf[:hashLen])
	switch k {
	case hashSHA256:
		sha256StatePool.Put(st)
	case hashSHA384:
		sha384StatePool.Put(st)
	default:
		panic("hkdf: unknown hash kind")
	}
}

// initKey populates st.ipad and st.opad for key per RFC 2104, Section 2.
func (st *hkdfState) initKey(key []byte, blockSize int) {
	if len(key) > blockSize {
		st.h.Reset()
		st.writeNoEscape(key)
		key = st.h.Sum(st.keyBuf[:0])
	}
	for i := 0; i < len(key); i++ {
		st.ipad[i] = key[i] ^ 0x36
		st.opad[i] = key[i] ^ 0x5c
	}
	for i := len(key); i < blockSize; i++ {
		st.ipad[i] = 0x36
		st.opad[i] = 0x5c
	}
}

// expandWithKeyInto writes HKDF-Expand(prk, info, len(out)) into out assuming
// st.ipad and st.opad have already been initialized via st.initKey(prk, blockSize).
func (st *hkdfState) expandWithKeyInto(k hashKind, info, out []byte) {
	hashLen := k.size()
	blockSize := k.blockSize()

	n := (len(out) + hashLen - 1) / hashLen
	if n > 255 {
		panic("hkdf: requested key length too large")
	}
	if n == 0 {
		return
	}

	var prev []byte
	for i := 1; i <= n; i++ {
		// T(i) = HMAC-Hash(PRK, T(i-1) || info || byte(i))
		st.h.Reset()
		st.h.Write(st.ipad[:blockSize])
		if len(prev) > 0 {
			st.h.Write(prev)
		}
		if len(info) > 0 {
			st.writeNoEscape(info)
		}
		st.ctr[0] = byte(i)
		st.h.Write(st.ctr[:1])
		innerSum := st.h.Sum(st.digest[:0])

		st.h.Reset()
		st.h.Write(st.opad[:blockSize])
		st.h.Write(innerSum)
		prev = st.h.Sum(st.prev[:0])
		copy(out[(i-1)*hashLen:], prev)
	}
}

// expandInto writes HKDF-Expand(prk, info, len(out)) into out using st.
func (st *hkdfState) expandInto(k hashKind, prk, info, out []byte) {
	hashLen := k.size()
	blockSize := k.blockSize()

	n := (len(out) + hashLen - 1) / hashLen
	if n > 255 {
		panic("hkdf: requested key length too large")
	}
	if n == 0 {
		return
	}

	st.initKey(prk, blockSize)
	st.expandWithKeyInto(k, info, out)
}

// hmacWithKeyInto computes HMAC-Hash(key, data) into out (which must have
// length hashLen and must not alias st.digest) assuming st.ipad and st.opad
// have already been initialized via st.initKey.
func (st *hkdfState) hmacWithKeyInto(k hashKind, data, out []byte) {
	blockSize := k.blockSize()

	st.h.Reset()
	st.h.Write(st.ipad[:blockSize])
	st.writeNoEscape(data)
	innerSum := st.h.Sum(st.digest[:0])

	st.h.Reset()
	st.h.Write(st.opad[:blockSize])
	st.h.Write(innerSum)
	sum := st.h.Sum(st.digest[:0])
	copy(out, sum)
}

func buildTLS13Label(st *hkdfState, label string, context []byte, length int) []byte {
	if len("tls13 ")+len(label) > 255 || len(context) > 255 {
		panic("tls13: label or context too long")
	}
	b := st.labelBuf[:0]
	b = append(b, byte(length>>8), byte(length))
	b = append(b, byte(len("tls13 ")+len(label)))
	b = append(b, "tls13 "...)
	b = append(b, label...)
	b = append(b, byte(len(context)))
	b = append(b, context...)
	return b
}

// ZeroHashLen returns a read-only zero slice of h.Size() bytes.
// Callers must not modify the returned slice.
func ZeroHashLen(h crypto.Hash) []byte {
	return zeroBuf[:hashKindForHash(h).size()]
}

// HMACInto computes HMAC-Hash(key, data) and appends the digest to dst using a
// pooled hkdfState. When cap(dst)-len(dst) >= h.Size(), it performs 0 heap allocations.
func HMACInto(h crypto.Hash, dst, key, data []byte) []byte {
	kind := hashKindForHash(h)
	blockSize := kind.blockSize()

	st := getState(kind)
	st.initKey(key, blockSize)

	st.h.Reset()
	st.h.Write(st.ipad[:blockSize])
	st.writeNoEscape(data)
	innerSum := st.h.Sum(st.digest[:0])

	st.h.Reset()
	st.h.Write(st.opad[:blockSize])
	st.h.Write(innerSum)
	sum := st.h.Sum(st.scratch[:0])
	out := append(dst, sum...)

	putState(st, kind)
	return out
}

// HMAC computes HMAC-Hash(key, data) using a pooled hkdfState.
func HMAC(h crypto.Hash, key, data []byte) []byte {
	kind := hashKindForHash(h)
	return HMACInto(h, make([]byte, 0, kind.size()), key, data)
}

// ExtractInto implements HKDF-Extract(salt, IKM) -> PRK (RFC 5869, Section 2.2),
// appending the result to dst without allocating when dst has enough capacity.
func ExtractInto(h crypto.Hash, dst, secret, salt []byte) []byte {
	kind := hashKindForHash(h)
	if salt == nil {
		// Use zeros of hash length as the default salt.
		salt = zeroBuf[:kind.size()]
	}
	return HMACInto(h, dst, salt, secret)
}

// Extract implements HKDF-Extract(salt, IKM) -> PRK (RFC 5869, Section 2.2).
func Extract(h crypto.Hash, secret, salt []byte) []byte {
	kind := hashKindForHash(h)
	return ExtractInto(h, make([]byte, 0, kind.size()), secret, salt)
}

// ExpandBytesInto implements HKDF-Expand(PRK, info, len(dst)) -> OKM (RFC 5869,
// Section 2.3), writing directly into dst without heap allocations.
func ExpandBytesInto(h crypto.Hash, dst, prk, info []byte) []byte {
	kind := hashKindForHash(h)
	hashLen := kind.size()

	n := (len(dst) + hashLen - 1) / hashLen
	if n > 255 {
		panic("hkdf: requested key length too large")
	}
	if n == 0 {
		return dst
	}

	st := getState(kind)
	st.expandInto(kind, prk, info, dst)
	putState(st, kind)
	return dst
}

// ExpandBytes implements HKDF-Expand(PRK, info, L) -> OKM (RFC 5869, Section 2.3)
// taking info as a []byte without string conversion allocation.
func ExpandBytes(h crypto.Hash, prk, info []byte, keyLength int) []byte {
	// out is always heap-allocated: the caller receives a long-lived secret
	// or key that lives for the connection lifetime.
	return ExpandBytesInto(h, make([]byte, keyLength), prk, info)
}

// Expand implements HKDF-Expand(PRK, info, L) -> OKM (RFC 5869, Section 2.3).
func Expand(h crypto.Hash, prk []byte, info string, keyLength int) []byte {
	var infoBytes []byte
	if len(info) > 0 {
		infoBytes = unsafe.Slice(unsafe.StringData(info), len(info))
	}
	return ExpandBytes(h, prk, infoBytes, keyLength)
}

// ExpandTLS13TrafficKeys derives both the TLS 1.3 traffic "key" and "iv" from
// secret in a single pooled hkdfState checkout and a single HMAC key schedule
// initialization (RFC 8446, Section 7.3).
func ExpandTLS13TrafficKeys(h crypto.Hash, secret, keyOut, ivOut []byte) {
	kind := hashKindForHash(h)
	blockSize := kind.blockSize()

	st := getState(kind)
	st.initKey(secret, blockSize)

	keyInfo := buildTLS13Label(st, "key", nil, len(keyOut))
	st.expandWithKeyInto(kind, keyInfo, keyOut)

	ivInfo := buildTLS13Label(st, "iv", nil, len(ivOut))
	st.expandWithKeyInto(kind, ivInfo, ivOut)

	putState(st, kind)
}

// ExpandTLS13LabelInto implements RFC 8446 Section 7.1 HKDF-Expand-Label
// writing len(dst) bytes directly into dst with 0 heap allocations.
func ExpandTLS13LabelInto(h crypto.Hash, dst, secret []byte, label string, context []byte) []byte {
	kind := hashKindForHash(h)
	st := getState(kind)
	info := buildTLS13Label(st, label, context, len(dst))
	st.expandInto(kind, secret, info, dst)
	putState(st, kind)
	return dst
}

// ExpandTLS13Label implements RFC 8446 Section 7.1 HKDF-Expand-Label using a
// single pooled hkdfState (0 temporary allocations).
func ExpandTLS13Label(h crypto.Hash, secret []byte, label string, context []byte, length int) []byte {
	return ExpandTLS13LabelInto(h, make([]byte, length), secret, label, context)
}

// ExpandTLS13LabelFromTranscriptInto computes HKDF-Expand-Label(secret, label,
// transcript.Sum(), len(dst)) directly into dst with 0 heap allocations.
func ExpandTLS13LabelFromTranscriptInto(h crypto.Hash, dst, secret []byte, label string, transcript fips140.Hash) []byte {
	kind := hashKindForHash(h)
	st := getState(kind)
	ctx := transcript.Sum(st.digest[:0])
	info := buildTLS13Label(st, label, ctx, len(dst))
	st.expandInto(kind, secret, info, dst)
	putState(st, kind)
	return dst
}

// ExpandTLS13LabelFromTranscript computes HKDF-Expand-Label(secret, label,
// transcript.Sum(), length) without allocating a slice for transcript.Sum().
func ExpandTLS13LabelFromTranscript(h crypto.Hash, secret []byte, label string, transcript fips140.Hash, length int) []byte {
	return ExpandTLS13LabelFromTranscriptInto(h, make([]byte, length), secret, label, transcript)
}

// TLS12PHash implements TLS 1.2 P_hash (RFC 5246, Section 5) using a single
// pooled hkdfState and one HMAC key schedule initialization (0 allocations).
func TLS12PHash(h crypto.Hash, result, secret, seed []byte) {
	TLS12PHashLabel(h, result, secret, "", seed)
}

// TLS12PHashLabel implements TLS 1.2 P_hash(secret, label || seed) by streaming
// label and seed directly into the pooled HMAC state without allocating or
// copying a concatenated labelAndSeed buffer.
func TLS12PHashLabel(h crypto.Hash, result, secret []byte, label string, seed []byte) {
	if len(result) == 0 {
		return
	}
	kind := hashKindForHash(h)
	hashLen := kind.size()
	blockSize := kind.blockSize()

	st := getState(kind)
	st.initKey(secret, blockSize)

	// A(1) = HMAC(secret, label || seed)
	a := st.prev[:hashLen]
	st.h.Reset()
	st.h.Write(st.ipad[:blockSize])
	if len(label) > 0 {
		st.writeStringNoEscape(label)
	}
	st.writeNoEscape(seed)
	innerSum := st.h.Sum(st.digest[:0])
	st.h.Reset()
	st.h.Write(st.opad[:blockSize])
	st.h.Write(innerSum)
	st.h.Sum(a[:0])

	for len(result) > 0 {
		// P_hash chunk = HMAC(secret, A(i) || label || seed)
		st.h.Reset()
		st.h.Write(st.ipad[:blockSize])
		st.h.Write(a)
		if len(label) > 0 {
			st.writeStringNoEscape(label)
		}
		st.writeNoEscape(seed)
		innerSum := st.h.Sum(st.digest[:0])

		st.h.Reset()
		st.h.Write(st.opad[:blockSize])
		st.h.Write(innerSum)
		chunk := st.h.Sum(st.scratch[:0])

		n := copy(result, chunk)
		result = result[n:]
		if len(result) == 0 {
			break
		}

		// A(i+1) = HMAC(secret, A(i))
		st.hmacWithKeyInto(kind, a, st.transcriptBuf[:hashLen])
		copy(a, st.transcriptBuf[:hashLen])
	}

	putState(st, kind)
}

// HPKELabeledExtractInto computes HKDF-Extract(salt, "HPKE-v1" || suiteID || label || inputKey)
// directly into dst[:hashLen] by streaming inputs into a pooled hkdfState without
// allocating an intermediate labeled_ikm buffer or escaping caller stack buffers.
func HPKELabeledExtractInto(h crypto.Hash, dst, suiteID, salt []byte, label string, inputKey []byte) []byte {
	kind := hashKindForHash(h)
	hashLen := kind.size()
	blockSize := kind.blockSize()
	if cap(dst) < hashLen {
		dst = make([]byte, hashLen)
	} else {
		dst = dst[:hashLen]
	}

	st := getState(kind)
	st.initKey(salt, blockSize)

	st.h.Reset()
	st.h.Write(st.ipad[:blockSize])
	st.writeStringNoEscape("HPKE-v1")
	st.writeNoEscape(suiteID)
	st.writeStringNoEscape(label)
	st.writeNoEscape(inputKey)
	innerSum := st.h.Sum(st.digest[:0])

	st.h.Reset()
	st.h.Write(st.opad[:blockSize])
	st.h.Write(innerSum)
	sum := st.h.Sum(st.scratch[:0])
	copy(dst, sum)
	putState(st, kind)
	return dst
}

// HPKELabeledExpandInto computes HKDF-Expand(prk, I2OSP(length,2) || "HPKE-v1" || suiteID || label || info, length)
// directly into dst[:length] using a pooled hkdfState without allocating an
// intermediate labeled_info buffer or escaping caller stack buffers.
func HPKELabeledExpandInto(h crypto.Hash, dst, suiteID, prk []byte, label string, info []byte, length uint16) []byte {
	var out []byte
	if cap(dst) < int(length) {
		out = make([]byte, length)
	} else {
		out = dst[:length]
	}
	if length == 0 {
		return out
	}
	kind := hashKindForHash(h)
	hashLen := kind.size()
	blockSize := kind.blockSize()
	n := (int(length) + hashLen - 1) / hashLen
	if n > 255 {
		panic("hkdf: requested key length too large")
	}

	st := getState(kind)
	st.initKey(prk, blockSize)

	st.labelBuf[0] = byte(length >> 8)
	st.labelBuf[1] = byte(length)

	var prev []byte
	for i := 1; i <= n; i++ {
		st.h.Reset()
		st.h.Write(st.ipad[:blockSize])
		if len(prev) > 0 {
			st.h.Write(prev)
		}
		st.h.Write(st.labelBuf[:2])
		st.writeStringNoEscape("HPKE-v1")
		st.writeNoEscape(suiteID)
		st.writeStringNoEscape(label)
		if len(info) > 0 {
			st.writeNoEscape(info)
		}
		st.ctr[0] = byte(i)
		st.h.Write(st.ctr[:1])
		innerSum := st.h.Sum(st.digest[:0])

		st.h.Reset()
		st.h.Write(st.opad[:blockSize])
		st.h.Write(innerSum)
		prev = st.h.Sum(st.prev[:0])
		copy(out[(i-1)*hashLen:], prev)
	}

	putState(st, kind)
	return out
}

// ExpandTLS13Exporter computes HKDF-Expand-Label(secret, "exporter", H(context), length)
// using a single pooled hkdfState.
func ExpandTLS13Exporter(h crypto.Hash, secret []byte, context []byte, length int) []byte {
	kind := hashKindForHash(h)
	st := getState(kind)
	st.h.Reset()
	st.writeNoEscape(context)
	ctxHash := st.h.Sum(st.digest[:0])
	info := buildTLS13Label(st, "exporter", ctxHash, length)
	out := make([]byte, length)
	st.expandInto(kind, secret, info, out)
	putState(st, kind)
	return out
}

// TLS13FinishedHashInto computes HMAC(HKDF-Expand-Label(baseKey, "finished", "", hashLen),
// transcript.Sum()) and appends the MAC to dst with 0 heap allocations when
// cap(dst)-len(dst) >= h.Size().
func TLS13FinishedHashInto(h crypto.Hash, dst, baseKey []byte, transcript fips140.Hash) []byte {
	kind := hashKindForHash(h)
	hashLen := kind.size()
	blockSize := kind.blockSize()

	st := getState(kind)
	// Label for "finished" with empty context is 2 + 1 + 14 + 1 = 18 bytes at labelBuf[:18].
	info := buildTLS13Label(st, "finished", nil, hashLen)
	finishedKey := st.labelBuf[64 : 64+hashLen]
	st.expandInto(kind, baseKey, info, finishedKey)

	transcriptSum := transcript.Sum(st.labelBuf[128:128])

	st.initKey(finishedKey, blockSize)
	clear(finishedKey)

	st.h.Reset()
	st.h.Write(st.ipad[:blockSize])
	st.h.Write(transcriptSum)
	innerSum := st.h.Sum(st.digest[:0])

	st.h.Reset()
	st.h.Write(st.opad[:blockSize])
	st.h.Write(innerSum)
	sum := st.h.Sum(st.scratch[:0])
	out := append(dst, sum...)

	putState(st, kind)
	return out
}

// TLS13FinishedHash computes HMAC(HKDF-Expand-Label(baseKey, "finished", "", hashLen),
// transcript.Sum()) using a single pooled hkdfState and allocating only the returned MAC.
func TLS13FinishedHash(h crypto.Hash, baseKey []byte, transcript fips140.Hash) []byte {
	kind := hashKindForHash(h)
	return TLS13FinishedHashInto(h, make([]byte, 0, kind.size()), baseKey, transcript)
}

// DeriveTLS13HandshakeSecrets derives (clientHandshakeSecret, serverHandshakeSecret,
// masterSecret) in a single pooled hkdfState checkout and a single transcript.Sum()
// call, reusing the handshakeSecret HMAC key schedule across all three derivations
// (client handshake traffic, server handshake traffic, and "derived" for masterSecret).
//
// If precomputedDerived is non-nil (non-PSK fast path), earlySecret is unused and
// the initial Derive-Secret(earlySecret, "derived", "") step is skipped.
func DeriveTLS13HandshakeSecrets(
	h crypto.Hash,
	earlySecret, precomputedDerived, sharedSecret, emptyHash []byte,
	transcript fips140.Hash,
) (clientSecret, serverSecret, masterSecret []byte) {
	kind := hashKindForHash(h)
	hashLen := kind.size()
	blockSize := kind.blockSize()

	st := getState(kind)

	earlyDerived := precomputedDerived
	if earlyDerived == nil {
		derivedInfo := buildTLS13Label(st, "derived", emptyHash, hashLen)
		earlyDerived = st.scratch[:hashLen]
		st.expandInto(kind, earlySecret, derivedInfo, earlyDerived)
	}

	if sharedSecret == nil {
		sharedSecret = zeroBuf[:hashLen]
	}
	st.initKey(earlyDerived, blockSize)
	hsSecret := st.scratch[:hashLen]
	st.hmacWithKeyInto(kind, sharedSecret, hsSecret)

	transcriptSum := transcript.Sum(st.transcriptBuf[:0])

	// Initialize HMAC key schedule once for handshakeSecret and derive
	// client_handshake_traffic_secret, server_handshake_traffic_secret, and "derived".
	st.initKey(hsSecret, blockSize)

	clientSecret = make([]byte, hashLen)
	cInfo := buildTLS13Label(st, "c hs traffic", transcriptSum, hashLen)
	st.expandWithKeyInto(kind, cInfo, clientSecret)

	serverSecret = make([]byte, hashLen)
	sInfo := buildTLS13Label(st, "s hs traffic", transcriptSum, hashLen)
	st.expandWithKeyInto(kind, sInfo, serverSecret)

	derivedHS := st.scratch[:hashLen]
	dInfo := buildTLS13Label(st, "derived", emptyHash, hashLen)
	st.expandWithKeyInto(kind, dInfo, derivedHS)

	// masterSecret = HKDF-Extract(salt = derivedHS, IKM = 0^hashLen)
	st.initKey(derivedHS, blockSize)
	masterSecret = make([]byte, hashLen)
	st.hmacWithKeyInto(kind, zeroBuf[:hashLen], masterSecret)

	putState(st, kind)
	return clientSecret, serverSecret, masterSecret
}

// ExpandTLS13ThreeLabelsFromTranscript derives three hash.Size()-byte secrets
// from the same PRK and transcript hash in a single pooled hkdfState checkout,
// one HMAC key schedule initialization, and one transcript.Sum() call.
// Each output slice is allocated independently so callers can discard any
// subset without pinning the remaining secrets in memory.
func ExpandTLS13ThreeLabelsFromTranscript(
	h crypto.Hash,
	secret []byte,
	label1, label2, label3 string,
	transcript fips140.Hash,
) (out1, out2, out3 []byte) {
	kind := hashKindForHash(h)
	hashLen := kind.size()
	blockSize := kind.blockSize()

	st := getState(kind)
	transcriptSum := transcript.Sum(st.transcriptBuf[:0])
	st.initKey(secret, blockSize)

	out1 = make([]byte, hashLen)
	info1 := buildTLS13Label(st, label1, transcriptSum, hashLen)
	st.expandWithKeyInto(kind, info1, out1)

	out2 = make([]byte, hashLen)
	info2 := buildTLS13Label(st, label2, transcriptSum, hashLen)
	st.expandWithKeyInto(kind, info2, out2)

	out3 = make([]byte, hashLen)
	info3 := buildTLS13Label(st, label3, transcriptSum, hashLen)
	st.expandWithKeyInto(kind, info3, out3)

	putState(st, kind)
	return out1, out2, out3
}

func GetBufOrMake(size int) []byte {
	if GetBuffer != nil {
		return GetBuffer(size)
	}
	return make([]byte, size)
}

func PutBufIfSet(buf []byte) {
	if PutBuffer != nil && buf != nil {
		PutBuffer(buf)
	}
}
