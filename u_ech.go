package tls

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"sync"

	"github.com/refraction-networking/utls/cryptobyte"
	"github.com/refraction-networking/utls/dicttls"
)

// Unstable API: This is a work in progress and may change in the future. Using
// it in your application may cause your application to break when updating to
// a new version of uTLS.

const (
	OuterClientHello byte = 0x00
	InnerClientHello byte = 0x01
)

type EncryptedClientHelloExtension interface {
	// TLSExtension must be implemented by all EncryptedClientHelloExtension implementations.
	TLSExtension

	// MarshalClientHello is called by (*UConn).MarshalClientHello() when an ECH extension
	// is present to allow the ECH extension to take control of the generation of the
	// entire ClientHello message.
	MarshalClientHello(*UConn) error

	mustEmbedUnimplementedECHExtension()
}

type ECHExtension = EncryptedClientHelloExtension // alias

// type guard: GREASEEncryptedClientHelloExtension must implement EncryptedClientHelloExtension
var (
	_ EncryptedClientHelloExtension = (*GREASEEncryptedClientHelloExtension)(nil)

	_ EncryptedClientHelloExtension = (*UnimplementedECHExtension)(nil)
)

type GREASEEncryptedClientHelloExtension struct {
	CandidateCipherSuites []HPKESymmetricCipherSuite
	cipherSuite           HPKESymmetricCipherSuite // randomly picked from CandidateCipherSuites or generated if empty
	CandidateConfigIds    []uint8
	configId              uint8    // randomly picked from CandidateConfigIds or generated if empty
	EncapsulatedKey       []byte   // if empty, will generate random bytes
	CandidatePayloadLens  []uint16 // Pre-encryption. If 0, will pick 128(+16=144)
	payload               []byte   // payload should be calculated ONCE and stored here, HRR will reuse this

	initOnce sync.Once
	initErr  error

	// Per-instance default backing arrays for BoringGREASEECH() to avoid
	// extra heap allocations without aliasing mutable package globals.
	defaultCipherSuites [1]HPKESymmetricCipherSuite
	defaultPayloadLens  [4]uint16
	defaultRandBuf      [280]byte

	UnimplementedECHExtension
}

type GREASEECHExtension = GREASEEncryptedClientHelloExtension // alias

// init initializes the GREASEEncryptedClientHelloExtension with random values if they are not set.
//
// Based on cloudflare/go's echGenerateGreaseExt()
func (g *GREASEEncryptedClientHelloExtension) init() error {
	g.initOnce.Do(func() {
		const x25519EncapKeyLen = 32

		needEncap := len(g.EncapsulatedKey) == 0
		needPayload := len(g.payload) == 0

		var maxEncodedLen uint16
		if needPayload {
			if len(g.CandidatePayloadLens) == 0 {
				g.CandidatePayloadLens = []uint16{128}
			}
			for _, l := range g.CandidatePayloadLens {
				if l > maxEncodedLen {
					maxEncodedLen = l
				}
			}
		}

		// Compute the total random bytes needed so config_id, candidate selection,
		// encapsulated key, and payload are all drawn in a single crypto/rand.Read.
		var selBytes int
		if len(g.CandidateConfigIds) == 0 {
			selBytes += 1
		} else if len(g.CandidateConfigIds) > 1 {
			selBytes += 4
		}
		if len(g.CandidateCipherSuites) > 1 {
			selBytes += 4
		}
		if needPayload && len(g.CandidatePayloadLens) > 1 {
			selBytes += 4
		}

		var encapBytes, maxPayloadBytes int
		if needEncap {
			encapBytes = x25519EncapKeyLen
		}
		if needPayload {
			maxPayloadBytes = int(maxEncodedLen) + 16
		}

		var buf []byte
		if totalRand := selBytes + encapBytes + maxPayloadBytes; totalRand > 0 {
			if totalRand <= len(g.defaultRandBuf) {
				buf = g.defaultRandBuf[:totalRand]
			} else {
				buf = make([]byte, totalRand)
			}
			if _, err := rand.Read(buf); err != nil {
				g.initErr = fmt.Errorf("tls: generating grease ech random bytes: %w", err)
				return
			}
		}
		off := 0

		// Set the config_id field to a random byte.
		//
		// Note: must not reuse this extension unless for HRR. It is required
		// to generate new random bytes for config_id for each new ClientHello,
		// but reuse the same config_id for HRR.
		switch len(g.CandidateConfigIds) {
		case 0:
			g.configId = buf[off]
			off++
		case 1:
			g.configId = g.CandidateConfigIds[0]
		default:
			idx := (uint64(binary.LittleEndian.Uint32(buf[off:off+4])) * uint64(len(g.CandidateConfigIds))) >> 32
			off += 4
			g.configId = g.CandidateConfigIds[idx]
		}

		// Set the cipher_suite field to a supported HpkeSymmetricCipherSuite.
		// The selection SHOULD vary to exercise all supported configurations,
		// but MAY be held constant for successive connections to the same server
		// in the same session.
		switch len(g.CandidateCipherSuites) {
		case 0:
			g.cipherSuite = HPKESymmetricCipherSuite{uint16(defaultHpkeKdf), uint16(defaultHpkeAead)}
		case 1:
			g.cipherSuite = g.CandidateCipherSuites[0]
		default:
			idx := (uint64(binary.LittleEndian.Uint32(buf[off:off+4])) * uint64(len(g.CandidateCipherSuites))) >> 32
			off += 4
			g.cipherSuite = g.CandidateCipherSuites[idx]
		}

		var payloadLen int
		if needPayload {
			switch g.cipherSuite.AeadId {
			case dicttls.AEAD_AES_128_GCM, dicttls.AEAD_AES_256_GCM, dicttls.AEAD_CHACHA20_POLY1305:
			default:
				g.initErr = fmt.Errorf("tls: invalid GREASE ECH AEAD identifier: %#x", g.cipherSuite.AeadId)
				return
			}
			var encodedLen uint16
			if len(g.CandidatePayloadLens) == 1 {
				encodedLen = g.CandidatePayloadLens[0]
			} else {
				idx := (uint64(binary.LittleEndian.Uint32(buf[off:off+4])) * uint64(len(g.CandidatePayloadLens))) >> 32
				off += 4
				encodedLen = g.CandidatePayloadLens[idx]
			}
			payloadLen = cipherLen(g.cipherSuite.AeadId, int(encodedLen))
		}

		// For GREASE ECH with DHKEM_X25519_HKDF_SHA256, enc is 32 uniformly random bytes
		// (RFC 9849 / draft-ietf-tls-esni Section 6.2).
		if needEncap {
			g.EncapsulatedKey = buf[off : off+x25519EncapKeyLen : off+x25519EncapKeyLen]
			off += x25519EncapKeyLen
		}

		if needPayload {
			g.payload = buf[off : off+payloadLen : off+payloadLen]
		}
	})

	return g.initErr
}

// writeToUConn implements TLSExtension.
//
// For ECH extensions, writeToUConn simply points the ech field in UConn to the extension.
func (g *GREASEEncryptedClientHelloExtension) writeToUConn(uconn *UConn) error {
	uconn.ech = g
	return nil
}

// Len implements TLSExtension.
func (g *GREASEEncryptedClientHelloExtension) Len() int {
	_ = g.init()
	return 2 + 2 + 1 /* ClientHello Type */ + 4 /* CipherSuite */ + 1 /* Config ID */ + 2 + len(g.EncapsulatedKey) + 2 + len(g.payload)
}

// Read implements TLSExtension.
func (g *GREASEEncryptedClientHelloExtension) Read(b []byte) (int, error) {
	if err := g.init(); err != nil {
		return 0, err
	}
	if len(g.EncapsulatedKey) > 0xffff {
		return 0, errors.New("tls: grease ech encapsulated key exceeds 65535 bytes")
	}
	if len(g.payload) > 0xffff {
		return 0, errors.New("tls: grease ech payload exceeds 65535 bytes")
	}
	extLen := 2 + 2 + 1 + 4 + 1 + 2 + len(g.EncapsulatedKey) + 2 + len(g.payload)
	if extLen-4 > 0xffff {
		return 0, errors.New("tls: grease ech extension length exceeds 65535 bytes")
	}
	if len(b) < extLen {
		return 0, io.ErrShortBuffer
	}

	b[0] = byte(utlsExtensionECH >> 8)
	b[1] = byte(utlsExtensionECH & 0xFF)
	b[2] = byte((extLen - 4) >> 8)
	b[3] = byte((extLen - 4) & 0xFF)
	b[4] = OuterClientHello
	b[5] = byte(g.cipherSuite.KdfId >> 8)
	b[6] = byte(g.cipherSuite.KdfId & 0xFF)
	b[7] = byte(g.cipherSuite.AeadId >> 8)
	b[8] = byte(g.cipherSuite.AeadId & 0xFF)
	b[9] = g.configId
	b[10] = byte(len(g.EncapsulatedKey) >> 8)
	b[11] = byte(len(g.EncapsulatedKey) & 0xFF)
	copy(b[12:], g.EncapsulatedKey)
	b[12+len(g.EncapsulatedKey)] = byte(len(g.payload) >> 8)
	b[12+len(g.EncapsulatedKey)+1] = byte(len(g.payload) & 0xFF)
	copy(b[12+len(g.EncapsulatedKey)+2:], g.payload)

	return extLen, io.EOF
}

// MarshalClientHello implements EncryptedClientHelloExtension.
func (*GREASEEncryptedClientHelloExtension) MarshalClientHello(*UConn) error {
	return errors.New("tls: grease ech: MarshalClientHello() is not implemented, use (*UConn).MarshalClientHello() instead")
}

// Write implements TLSExtensionWriter.
func (g *GREASEEncryptedClientHelloExtension) Write(b []byte) (int, error) {
	fullLen := len(b)
	extData := cryptobyte.String(b)

	// Check the extension type, it must be OuterClientHello otherwise we are not
	// parsing the correct extension
	var chType uint8 // 0: outer, 1: inner
	var ignored cryptobyte.String
	if !extData.ReadUint8(&chType) || chType != 0 {
		return fullLen, errors.New("bad Client Hello type, expected 0, got " + fmt.Sprintf("%d", chType))
	}

	// Parse the cipher suite
	if !extData.ReadUint16(&g.cipherSuite.KdfId) || !extData.ReadUint16(&g.cipherSuite.AeadId) {
		return fullLen, errors.New("bad cipher suite")
	}
	if g.cipherSuite.KdfId != dicttls.HKDF_SHA256 &&
		g.cipherSuite.KdfId != dicttls.HKDF_SHA384 &&
		g.cipherSuite.KdfId != dicttls.HKDF_SHA512 {
		return fullLen, errors.New("bad KDF ID: " + fmt.Sprintf("%d", g.cipherSuite.KdfId))
	}
	if g.cipherSuite.AeadId != dicttls.AEAD_AES_128_GCM &&
		g.cipherSuite.AeadId != dicttls.AEAD_AES_256_GCM &&
		g.cipherSuite.AeadId != dicttls.AEAD_CHACHA20_POLY1305 {
		return fullLen, errors.New("bad AEAD ID: " + fmt.Sprintf("%d", g.cipherSuite.AeadId))
	}
	g.CandidateCipherSuites = []HPKESymmetricCipherSuite{g.cipherSuite}

	// GREASE the ConfigId
	if !extData.ReadUint8(&g.configId) {
		return fullLen, errors.New("bad config ID")
	}
	// we don't write to CandidateConfigIds because we don't really want to reuse the same config_id

	// GREASE the EncapsulatedKey
	if !extData.ReadUint16LengthPrefixed(&ignored) {
		return fullLen, errors.New("bad encapsulated key")
	}
	g.EncapsulatedKey = make([]byte, len(ignored))
	n, err := rand.Read(g.EncapsulatedKey)
	if err != nil {
		return fullLen, fmt.Errorf("tls: generating grease ech encapsulated key: %w", err)
	}
	if n != len(g.EncapsulatedKey) {
		return fullLen, fmt.Errorf("tls: generating grease ech encapsulated key: short read for %d bytes", len(ignored)-n)
	}

	// GREASE the payload
	if !extData.ReadUint16LengthPrefixed(&ignored) {
		return fullLen, errors.New("bad payload")
	}
	overhead := cipherLen(g.cipherSuite.AeadId, 0)
	if len(ignored) < overhead {
		return fullLen, errors.New("bad payload")
	}
	g.CandidatePayloadLens = []uint16{uint16(len(ignored) - overhead)}

	return fullLen, nil
}

// UnimplementedECHExtension is a placeholder for an ECH extension that is not implemented.
// All implementations of EncryptedClientHelloExtension should embed this struct to ensure
// forward compatibility.
type UnimplementedECHExtension struct{}

// writeToUConn implements TLSExtension.
func (*UnimplementedECHExtension) writeToUConn(_ *UConn) error {
	return errors.New("tls: unimplemented ECHExtension")
}

// Len implements TLSExtension.
func (*UnimplementedECHExtension) Len() int {
	return 0
}

// Read implements TLSExtension.
func (*UnimplementedECHExtension) Read(_ []byte) (int, error) {
	return 0, errors.New("tls: unimplemented ECHExtension")
}

// MarshalClientHello implements EncryptedClientHelloExtension.
func (*UnimplementedECHExtension) MarshalClientHello(*UConn) error {
	return errors.New("tls: unimplemented ECHExtension")
}

// mustEmbedUnimplementedECHExtension is a noop function but is required to
// ensure forward compatibility.
func (*UnimplementedECHExtension) mustEmbedUnimplementedECHExtension() {
	panic("mustEmbedUnimplementedECHExtension() is not implemented")
}

// BoringGREASEECH returns a GREASE scheme BoringSSL uses by default.
func BoringGREASEECH() *GREASEEncryptedClientHelloExtension {
	ext := &GREASEEncryptedClientHelloExtension{
		defaultCipherSuites: [1]HPKESymmetricCipherSuite{
			{
				KdfId:  dicttls.HKDF_SHA256,
				AeadId: dicttls.AEAD_AES_128_GCM,
			},
		},
		defaultPayloadLens: [4]uint16{128, 160, 192, 224}, // +16: 144, 176, 208, 240
	}
	ext.CandidateCipherSuites = ext.defaultCipherSuites[:1:1]
	ext.CandidatePayloadLens = ext.defaultPayloadLens[:4:4]
	return ext
}
