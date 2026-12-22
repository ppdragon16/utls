// Copyright 2024 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package hpke

import (
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/rand"
	"errors"
	"math/bits"

	"github.com/refraction-networking/utls/internal/byteorder"
	"github.com/refraction-networking/utls/internal/hkdf"
	"golang.org/x/crypto/chacha20poly1305"
)

// testingOnlyGenerateKey is only used during testing, to provide
// a fixed test key to use when checking the RFC 9180 vectors.
var testingOnlyGenerateKey func() (*ecdh.PrivateKey, error)

type hkdfKDF struct {
	hash crypto.Hash
}

func (kdf *hkdfKDF) labeledExtractInto(dst, sid, salt []byte, label string, inputKey []byte) []byte {
	buf := hkdf.GetBufOrMake(7 + len(sid) + len(label) + len(inputKey))
	defer func() {
		clear(buf)
		hkdf.PutBufIfSet(buf)
	}()
	labeledIKM := buf[:0]
	labeledIKM = append(labeledIKM, "HPKE-v1"...)
	labeledIKM = append(labeledIKM, sid...)
	labeledIKM = append(labeledIKM, label...)
	labeledIKM = append(labeledIKM, inputKey...)
	return hkdf.ExtractInto(kdf.hash, dst[:0], labeledIKM, salt)
}

func (kdf *hkdfKDF) LabeledExtract(sid []byte, salt []byte, label string, inputKey []byte) []byte {
	return kdf.labeledExtractInto(make([]byte, 0, kdf.hash.Size()), sid, salt, label, inputKey)
}

func (kdf *hkdfKDF) labeledExpandInto(dst, suiteID, randomKey []byte, label string, info []byte, length uint16) []byte {
	buf := hkdf.GetBufOrMake(2 + 7 + len(suiteID) + len(label) + len(info))
	defer func() {
		clear(buf)
		hkdf.PutBufIfSet(buf)
	}()
	labeledInfo := buf[:0]
	labeledInfo = byteorder.BEAppendUint16(labeledInfo, length)
	labeledInfo = append(labeledInfo, "HPKE-v1"...)
	labeledInfo = append(labeledInfo, suiteID...)
	labeledInfo = append(labeledInfo, label...)
	labeledInfo = append(labeledInfo, info...)
	return hkdf.ExpandBytesInto(kdf.hash, dst[:length], randomKey, labeledInfo)
}

func (kdf *hkdfKDF) LabeledExpand(suiteID []byte, randomKey []byte, label string, info []byte, length uint16) []byte {
	return kdf.labeledExpandInto(make([]byte, length), suiteID, randomKey, label, info, length)
}

// dhKEM implements the KEM specified in RFC 9180, Section 4.1.
type dhKEM struct {
	dh  ecdh.Curve
	kdf hkdfKDF

	suiteID [5]byte
	nSecret uint16
}

type KemID uint16

const DHKEM_X25519_HKDF_SHA256 = 0x0020

var SupportedKEMs = map[uint16]struct {
	curve   ecdh.Curve
	hash    crypto.Hash
	nSecret uint16
}{
	// RFC 9180 Section 7.1
	DHKEM_X25519_HKDF_SHA256: {ecdh.X25519(), crypto.SHA256, 32},
}

func newDHKem(kemID uint16) (dhKEM, error) {
	suite, ok := SupportedKEMs[kemID]
	if !ok {
		return dhKEM{}, errors.New("unsupported suite ID")
	}
	var sid [5]byte
	sid[0], sid[1], sid[2] = 'K', 'E', 'M'
	byteorder.BEPutUint16(sid[3:], kemID)
	return dhKEM{
		dh:      suite.curve,
		kdf:     hkdfKDF{suite.hash},
		suiteID: sid,
		nSecret: suite.nSecret,
	}, nil
}

func (dh *dhKEM) extractAndExpandInto(dst, dhKey, kemContext []byte) []byte {
	var eaePRKBuf [64]byte
	defer clear(eaePRKBuf[:])
	eaePRK := dh.kdf.labeledExtractInto(eaePRKBuf[:], dh.suiteID[:], nil, "eae_prk", dhKey)
	return dh.kdf.labeledExpandInto(dst, dh.suiteID[:], eaePRK, "shared_secret", kemContext, dh.nSecret)
}

func (dh *dhKEM) ExtractAndExpand(dhKey, kemContext []byte) []byte {
	return dh.extractAndExpandInto(make([]byte, dh.nSecret), dhKey, kemContext)
}

func (dh *dhKEM) encapInto(dst []byte, pubRecipient *ecdh.PublicKey) (sharedSecret []byte, encapPub []byte, err error) {
	var privEph *ecdh.PrivateKey
	if testingOnlyGenerateKey != nil {
		privEph, err = testingOnlyGenerateKey()
	} else {
		privEph, err = dh.dh.GenerateKey(rand.Reader)
	}
	if err != nil {
		return nil, nil, err
	}
	dhVal, err := privEph.ECDH(pubRecipient)
	if err != nil {
		return nil, nil, err
	}
	encPubEph := privEph.PublicKey().Bytes()

	encPubRecip := pubRecipient.Bytes()
	var kemBuf [64]byte
	var kemContext []byte
	if len(encPubEph)+len(encPubRecip) <= len(kemBuf) {
		n := copy(kemBuf[:], encPubEph)
		n += copy(kemBuf[n:], encPubRecip)
		kemContext = kemBuf[:n]
	} else {
		kemContext = make([]byte, 0, len(encPubEph)+len(encPubRecip))
		kemContext = append(kemContext, encPubEph...)
		kemContext = append(kemContext, encPubRecip...)
	}

	return dh.extractAndExpandInto(dst, dhVal, kemContext), encPubEph, nil
}

func (dh *dhKEM) Encap(pubRecipient *ecdh.PublicKey) (sharedSecret []byte, encapPub []byte, err error) {
	return dh.encapInto(make([]byte, dh.nSecret), pubRecipient)
}

func (dh *dhKEM) decapInto(dst, encPubEph []byte, secRecipient *ecdh.PrivateKey) ([]byte, error) {
	pubEph, err := dh.dh.NewPublicKey(encPubEph)
	if err != nil {
		return nil, err
	}
	dhVal, err := secRecipient.ECDH(pubEph)
	if err != nil {
		return nil, err
	}
	encPubRecip := secRecipient.PublicKey().Bytes()
	var kemBuf [64]byte
	var kemContext []byte
	if len(encPubEph)+len(encPubRecip) <= len(kemBuf) {
		n := copy(kemBuf[:], encPubEph)
		n += copy(kemBuf[n:], encPubRecip)
		kemContext = kemBuf[:n]
	} else {
		kemContext = make([]byte, 0, len(encPubEph)+len(encPubRecip))
		kemContext = append(kemContext, encPubEph...)
		kemContext = append(kemContext, encPubRecip...)
	}

	return dh.extractAndExpandInto(dst, dhVal, kemContext), nil
}

func (dh *dhKEM) Decap(encPubEph []byte, secRecipient *ecdh.PrivateKey) ([]byte, error) {
	return dh.decapInto(make([]byte, dh.nSecret), encPubEph, secRecipient)
}

type context struct {
	aead cipher.AEAD

	baseNonce [12]byte
	nonceLen  uint8

	seqNum uint128
}

type Sender struct {
	context
}

type Receipient struct {
	context
}

var aesGCMNew = func(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

type AEADID uint16

const (
	AEAD_AES_128_GCM      = 0x0001
	AEAD_AES_256_GCM      = 0x0002
	AEAD_ChaCha20Poly1305 = 0x0003
)

var SupportedAEADs = map[uint16]struct {
	keySize   int
	nonceSize int
	aead      func([]byte) (cipher.AEAD, error)
}{
	// RFC 9180, Section 7.3
	AEAD_AES_128_GCM:      {keySize: 16, nonceSize: 12, aead: aesGCMNew},
	AEAD_AES_256_GCM:      {keySize: 32, nonceSize: 12, aead: aesGCMNew},
	AEAD_ChaCha20Poly1305: {keySize: chacha20poly1305.KeySize, nonceSize: chacha20poly1305.NonceSize, aead: chacha20poly1305.New},
}

type KDFID uint16

const KDF_HKDF_SHA256 = 0x0001

var SupportedKDFs = map[uint16]hkdfKDF{
	// RFC 9180, Section 7.2
	KDF_HKDF_SHA256: {crypto.SHA256},
}

func initContext(ctx *context, sharedSecret []byte, kemID, kdfID, aeadID uint16, info []byte) error {
	sid := suiteID(kemID, kdfID, aeadID)

	kdf, ok := SupportedKDFs[kdfID]
	if !ok {
		return errors.New("unsupported KDF id")
	}

	aeadInfo, ok := SupportedAEADs[aeadID]
	if !ok {
		return errors.New("unsupported AEAD id")
	}

	var pskIDHashBuf, infoHashBuf, secretBuf, keyBuf [64]byte
	defer func() {
		clear(secretBuf[:])
		clear(keyBuf[:])
	}()
	pskIDHash := kdf.labeledExtractInto(pskIDHashBuf[:], sid[:], nil, "psk_id_hash", nil)
	infoHash := kdf.labeledExtractInto(infoHashBuf[:], sid[:], nil, "info_hash", info)
	var ksBuf [65]byte
	var ksContext []byte
	if 1+len(pskIDHash)+len(infoHash) <= len(ksBuf) {
		ksBuf[0] = 0
		n := 1 + copy(ksBuf[1:], pskIDHash)
		n += copy(ksBuf[n:], infoHash)
		ksContext = ksBuf[:n]
	} else {
		ksContext = make([]byte, 0, 1+len(pskIDHash)+len(infoHash))
		ksContext = append(ksContext, 0)
		ksContext = append(ksContext, pskIDHash...)
		ksContext = append(ksContext, infoHash...)
	}

	secret := kdf.labeledExtractInto(secretBuf[:], sid[:], sharedSecret, "secret", nil)

	key := kdf.labeledExpandInto(keyBuf[:], sid[:], secret, "key", ksContext, uint16(aeadInfo.keySize) /* Nk - key size for AEAD */)

	aead, err := aeadInfo.aead(key)
	if err != nil {
		return err
	}

	*ctx = context{
		aead:     aead,
		nonceLen: uint8(aeadInfo.nonceSize),
	}
	kdf.labeledExpandInto(ctx.baseNonce[:], sid[:], secret, "base_nonce", ksContext, uint16(aeadInfo.nonceSize) /* Nn - nonce size for AEAD */)
	return nil
}

func SetupSender(kemID, kdfID, aeadID uint16, pub *ecdh.PublicKey, info []byte) ([]byte, *Sender, error) {
	kem, err := newDHKem(kemID)
	if err != nil {
		return nil, nil, err
	}
	var sharedSecretBuf [64]byte
	defer clear(sharedSecretBuf[:])
	sharedSecret, encapsulatedKey, err := kem.encapInto(sharedSecretBuf[:], pub)
	if err != nil {
		return nil, nil, err
	}

	sender := &Sender{}
	if err := initContext(&sender.context, sharedSecret, kemID, kdfID, aeadID, info); err != nil {
		return nil, nil, err
	}

	return encapsulatedKey, sender, nil
}

func SetupReceipient(kemID, kdfID, aeadID uint16, priv *ecdh.PrivateKey, info, encPubEph []byte) (*Receipient, error) {
	kem, err := newDHKem(kemID)
	if err != nil {
		return nil, err
	}
	var sharedSecretBuf [64]byte
	defer clear(sharedSecretBuf[:])
	sharedSecret, err := kem.decapInto(sharedSecretBuf[:], encPubEph, priv)
	if err != nil {
		return nil, err
	}

	rec := &Receipient{}
	if err := initContext(&rec.context, sharedSecret, kemID, kdfID, aeadID, info); err != nil {
		return nil, err
	}

	return rec, nil
}

func (ctx *context) nextNonce(buf *[16]byte) []byte {
	ctx.seqNum.copyTo(buf)
	nonce := buf[16-ctx.aead.NonceSize():]
	for i := 0; i < int(ctx.nonceLen); i++ {
		nonce[i] ^= ctx.baseNonce[i]
	}
	return nonce
}

func (ctx *context) incrementNonce() {
	// Message limit is, according to the RFC, 2^95+1, which
	// is somewhat confusing, but we do as we're told.
	if ctx.seqNum.bitLen() >= (ctx.aead.NonceSize()*8)-1 {
		panic("message limit reached")
	}
	ctx.seqNum = ctx.seqNum.addOne()
}

func (s *Sender) Seal(aad, plaintext []byte) ([]byte, error) {
	var nonceBuf [16]byte
	ciphertext := s.aead.Seal(nil, s.nextNonce(&nonceBuf), plaintext, aad)
	s.incrementNonce()
	return ciphertext, nil
}

func (r *Receipient) Open(aad, ciphertext []byte) ([]byte, error) {
	var nonceBuf [16]byte
	plaintext, err := r.aead.Open(nil, r.nextNonce(&nonceBuf), ciphertext, aad)
	if err != nil {
		return nil, err
	}
	r.incrementNonce()
	return plaintext, nil
}

func suiteID(kemID, kdfID, aeadID uint16) [10]byte {
	var sid [10]byte
	sid[0], sid[1], sid[2], sid[3] = 'H', 'P', 'K', 'E'
	byteorder.BEPutUint16(sid[4:], kemID)
	byteorder.BEPutUint16(sid[6:], kdfID)
	byteorder.BEPutUint16(sid[8:], aeadID)
	return sid
}

func ParseHPKEPublicKey(kemID uint16, bytes []byte) (*ecdh.PublicKey, error) {
	kemInfo, ok := SupportedKEMs[kemID]
	if !ok {
		return nil, errors.New("unsupported KEM id")
	}
	return kemInfo.curve.NewPublicKey(bytes)
}

func ParseHPKEPrivateKey(kemID uint16, bytes []byte) (*ecdh.PrivateKey, error) {
	kemInfo, ok := SupportedKEMs[kemID]
	if !ok {
		return nil, errors.New("unsupported KEM id")
	}
	return kemInfo.curve.NewPrivateKey(bytes)
}

type uint128 struct {
	hi, lo uint64
}

func (u uint128) addOne() uint128 {
	lo, carry := bits.Add64(u.lo, 1, 0)
	return uint128{u.hi + carry, lo}
}

func (u uint128) bitLen() int {
	return bits.Len64(u.hi) + bits.Len64(u.lo)
}

func (u uint128) copyTo(buf *[16]byte) {
	byteorder.BEPutUint64(buf[0:], u.hi)
	byteorder.BEPutUint64(buf[8:], u.lo)
}
