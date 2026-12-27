// Copyright 2009 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package tls

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/refraction-networking/utls/cryptobyte"
)

// addBytesWithLength appends a sequence of bytes to the cryptobyte.Builder. If
// the length of the sequence is not the value specified, it produces an error.
func addBytesWithLength(b *cryptobyte.Builder, v []byte, n int) {
	if len(v) != n {
		b.SetError(fmt.Errorf("invalid value length: expected %d, got %d", n, len(v)))
		return
	}
	b.AddBytes(v)
}

// addUint64 appends a big-endian, 64-bit value to the cryptobyte.Builder.
func addUint64(b *cryptobyte.Builder, v uint64) {
	b.AddUint32(uint32(v >> 32))
	b.AddUint32(uint32(v))
}

// readUint64 decodes a big-endian, 64-bit value into out and advances over it.
// It reports whether the read was successful.
func readUint64(s *cryptobyte.String, out *uint64) bool {
	var hi, lo uint32
	if !s.ReadUint32(&hi) || !s.ReadUint32(&lo) {
		return false
	}
	*out = uint64(hi)<<32 | uint64(lo)
	return true
}

// readUint8LengthPrefixed acts like s.ReadUint8LengthPrefixed, but targets a
// []byte instead of a cryptobyte.String.
func readUint8LengthPrefixed(s *cryptobyte.String, out *[]byte) bool {
	return s.ReadUint8LengthPrefixed((*cryptobyte.String)(out))
}

// readUint16LengthPrefixed acts like s.ReadUint16LengthPrefixed, but targets a
// []byte instead of a cryptobyte.String.
func readUint16LengthPrefixed(s *cryptobyte.String, out *[]byte) bool {
	return s.ReadUint16LengthPrefixed((*cryptobyte.String)(out))
}

// extSet tracks seen extension IDs during ClientHello/ServerHello unmarshaling.
// Up to 24 extensions are stored inline on the stack (covering all ServerHellos
// and modern browser ClientHellos such as Chrome with 18+ extensions with zero
// heap allocations), spilling to a map only when more than 24 extensions are
// present to avoid quadratic worst cases.
type extSet struct {
	inline   [24]uint16
	n        int
	overflow map[uint16]bool
}

// add records id and returns false if id was already present.
func (s *extSet) add(id uint16) bool {
	if s.overflow != nil {
		if s.overflow[id] {
			return false
		}
		s.overflow[id] = true
		return true
	}
	for i := 0; i < s.n; i++ {
		if s.inline[i] == id {
			return false
		}
	}
	if s.n < len(s.inline) {
		s.inline[s.n] = id
		s.n++
		return true
	}
	s.overflow = make(map[uint16]bool, len(s.inline)+8)
	for _, prev := range s.inline {
		s.overflow[prev] = true
	}
	s.overflow[id] = true
	return true
}

// readUint24LengthPrefixed acts like s.ReadUint24LengthPrefixed, but targets a
// []byte instead of a cryptobyte.String.
func readUint24LengthPrefixed(s *cryptobyte.String, out *[]byte) bool {
	return s.ReadUint24LengthPrefixed((*cryptobyte.String)(out))
}

type clientHelloMsg struct {
	original                         []byte
	vers                             uint16
	random                           []byte
	sessionId                        []byte
	cipherSuites                     []uint16
	compressionMethods               []uint8
	serverName                       string
	ocspStapling                     bool
	supportedCurves                  []CurveID
	supportedPoints                  []uint8
	ticketSupported                  bool
	sessionTicket                    []uint8
	supportedSignatureAlgorithms     []SignatureScheme
	supportedSignatureAlgorithmsCert []SignatureScheme
	secureRenegotiationSupported     bool
	secureRenegotiation              []byte
	extendedMasterSecret             bool
	alpnProtocols                    []string
	scts                             bool
	// ems                              bool // [uTLS] actually implemented due to its prevalence // removed since crypto/tls implements it
	supportedVersions       []uint16
	cookie                  []byte
	keyShares               []keyShare
	earlyData               bool
	pskModes                []uint8
	pskIdentities           []pskIdentity
	pskBinders              [][]byte
	quicTransportParameters []byte
	encryptedClientHello    []byte
	// extensions are only populated on the server-side of a handshake
	extensions []uint16

	// [uTLS]
	nextProtoNeg bool
}

func (m *clientHelloMsg) marshalMsgReorderOuterExtsTo(b *cryptobyte.Builder, echInner bool, outerExts []uint16) error {
	// [uTLS SECTION END]
	b.AddUint8(typeClientHello)
	b.AddUint24LengthPrefixed(func(body *cryptobyte.Builder) {
		body.AddUint16(m.vers)
		addBytesWithLength(body, m.random, 32)
		body.AddUint8LengthPrefixed(func(body *cryptobyte.Builder) {
			if !echInner {
				body.AddBytes(m.sessionId)
			}
		})
		body.AddUint16LengthPrefixed(func(body *cryptobyte.Builder) {
			for _, suite := range m.cipherSuites {
				body.AddUint16(suite)
			}
		})
		body.AddUint8LengthPrefixed(func(body *cryptobyte.Builder) {
			body.AddBytes(m.compressionMethods)
		})

		// Extensions built directly into passed-in b (zero-alloc).
		// RFC 5246, Section 7.4.1.4 forbids an empty extensions vector;
		// unwind the 2-byte length prefix if no extension was written.
		var emptyExts bool
		body.AddUint16LengthPrefixed(func(exts *cryptobyte.Builder) {
			if len(m.serverName) > 0 {
				// RFC 6066, Section 3
				exts.AddUint16(extensionServerName)
				exts.AddUint16LengthPrefixed(func(exts *cryptobyte.Builder) {
					exts.AddUint16LengthPrefixed(func(exts *cryptobyte.Builder) {
						exts.AddUint8(0) // name_type = host_name
						exts.AddUint16LengthPrefixed(func(exts *cryptobyte.Builder) {
							exts.AddString(m.serverName)
						})
					})
				})
			}
			if len(m.supportedPoints) > 0 && !echInner {
				// RFC 4492, Section 5.1.2
				exts.AddUint16(extensionSupportedPoints)
				exts.AddUint16LengthPrefixed(func(exts *cryptobyte.Builder) {
					exts.AddUint8LengthPrefixed(func(exts *cryptobyte.Builder) {
						exts.AddBytes(m.supportedPoints)
					})
				})
			}
			if m.ticketSupported && !echInner {
				// RFC 5077, Section 3.2
				exts.AddUint16(extensionSessionTicket)
				exts.AddUint16LengthPrefixed(func(exts *cryptobyte.Builder) {
					exts.AddBytes(m.sessionTicket)
				})
			}
			if m.secureRenegotiationSupported && !echInner {
				// RFC 5746, Section 3.2
				exts.AddUint16(extensionRenegotiationInfo)
				exts.AddUint16LengthPrefixed(func(exts *cryptobyte.Builder) {
					exts.AddUint8LengthPrefixed(func(exts *cryptobyte.Builder) {
						exts.AddBytes(m.secureRenegotiation)
					})
				})
			}
			if m.extendedMasterSecret && !echInner {
				// RFC 7627
				exts.AddUint16(extensionExtendedMasterSecret)
				exts.AddUint16(0) // empty extension_data
			}
			if m.scts {
				// RFC 6962, Section 3.3.1
				exts.AddUint16(extensionSCT)
				exts.AddUint16(0) // empty extension_data
			}
			if m.earlyData {
				// RFC 8446, Section 4.2.10
				exts.AddUint16(extensionEarlyData)
				exts.AddUint16(0) // empty extension_data
			}
			if m.quicTransportParameters != nil { // marshal zero-length parameters when present
				// RFC 9001, Section 8.2
				exts.AddUint16(extensionQUICTransportParameters)
				exts.AddUint16LengthPrefixed(func(exts *cryptobyte.Builder) {
					exts.AddBytes(m.quicTransportParameters)
				})
			}
			if len(m.encryptedClientHello) > 0 {
				exts.AddUint16(extensionEncryptedClientHello)
				exts.AddUint16LengthPrefixed(func(exts *cryptobyte.Builder) {
					exts.AddBytes(m.encryptedClientHello)
				})
			}
			// Note that any extension that can be compressed during ECH must be
			// contiguous. If any additional extensions are to be compressed they must
			// be added to the following block, so that they can be properly
			// decompressed on the other side.
			// When outerExts is provided (uTLS custom/preset outer ClientHello), only
			// defer an extension to ech_outer_extensions if it actually exists in
			// outerExts; otherwise marshal it inline in ClientHelloInner so extensions
			// missing from the outer spec (e.g. ALPN, status_request) are not dropped.
			canCompressOuter := func(extID uint16) bool {
				return echInner && (outerExts == nil || slices.Contains(outerExts, extID))
			}
			var echOuterExtsBuf [16]uint16
			echOuterExts := echOuterExtsBuf[:0]
			if m.ocspStapling {
				// RFC 4366, Section 3.6
				if canCompressOuter(extensionStatusRequest) {
					echOuterExts = append(echOuterExts, extensionStatusRequest)
				} else {
					exts.AddUint16(extensionStatusRequest)
					exts.AddUint16LengthPrefixed(func(exts *cryptobyte.Builder) {
						exts.AddUint8(1)  // status_type = ocsp
						exts.AddUint16(0) // empty responder_id_list
						exts.AddUint16(0) // empty request_extensions
					})
				}
			}
			if len(m.supportedCurves) > 0 {
				// RFC 4492, sections 5.1.1 and RFC 8446, Section 4.2.7
				if canCompressOuter(extensionSupportedCurves) {
					echOuterExts = append(echOuterExts, extensionSupportedCurves)
				} else {
					exts.AddUint16(extensionSupportedCurves)
					exts.AddUint16LengthPrefixed(func(exts *cryptobyte.Builder) {
						exts.AddUint16LengthPrefixed(func(exts *cryptobyte.Builder) {
							for _, curve := range m.supportedCurves {
								exts.AddUint16(uint16(curve))
							}
						})
					})
				}
			}
			if len(m.supportedSignatureAlgorithms) > 0 {
				// RFC 5246, Section 7.4.1.4.1
				if canCompressOuter(extensionSignatureAlgorithms) {
					echOuterExts = append(echOuterExts, extensionSignatureAlgorithms)
				} else {
					exts.AddUint16(extensionSignatureAlgorithms)
					exts.AddUint16LengthPrefixed(func(exts *cryptobyte.Builder) {
						exts.AddUint16LengthPrefixed(func(exts *cryptobyte.Builder) {
							for _, sigAlgo := range m.supportedSignatureAlgorithms {
								exts.AddUint16(uint16(sigAlgo))
							}
						})
					})
				}
			}
			if len(m.supportedSignatureAlgorithmsCert) > 0 {
				// RFC 8446, Section 4.2.3
				if canCompressOuter(extensionSignatureAlgorithmsCert) {
					echOuterExts = append(echOuterExts, extensionSignatureAlgorithmsCert)
				} else {
					exts.AddUint16(extensionSignatureAlgorithmsCert)
					exts.AddUint16LengthPrefixed(func(exts *cryptobyte.Builder) {
						exts.AddUint16LengthPrefixed(func(exts *cryptobyte.Builder) {
							for _, sigAlgo := range m.supportedSignatureAlgorithmsCert {
								exts.AddUint16(uint16(sigAlgo))
							}
						})
					})
				}
			}
			if len(m.alpnProtocols) > 0 {
				// RFC 7301, Section 3.1
				if canCompressOuter(extensionALPN) {
					echOuterExts = append(echOuterExts, extensionALPN)
				} else {
					exts.AddUint16(extensionALPN)
					exts.AddUint16LengthPrefixed(func(exts *cryptobyte.Builder) {
						exts.AddUint16LengthPrefixed(func(exts *cryptobyte.Builder) {
							for _, proto := range m.alpnProtocols {
								exts.AddUint8LengthPrefixed(func(exts *cryptobyte.Builder) {
									exts.AddString(proto)
								})
							}
						})
					})
				}
			}
			if len(m.supportedVersions) > 0 {
				// RFC 8446, Section 4.2.1
				if echInner && outerExts == nil { // uTLS
					echOuterExts = append(echOuterExts, extensionSupportedVersions)
				} else {
					exts.AddUint16(extensionSupportedVersions)
					exts.AddUint16LengthPrefixed(func(exts *cryptobyte.Builder) {
						exts.AddUint8LengthPrefixed(func(exts *cryptobyte.Builder) {
							for _, vers := range m.supportedVersions {
								exts.AddUint16(vers)
							}
						})
					})
				}
			}
			if len(m.cookie) > 0 {
				// RFC 8446, Section 4.2.2
				if canCompressOuter(extensionCookie) {
					echOuterExts = append(echOuterExts, extensionCookie)
				} else {
					exts.AddUint16(extensionCookie)
					exts.AddUint16LengthPrefixed(func(exts *cryptobyte.Builder) {
						exts.AddUint16LengthPrefixed(func(exts *cryptobyte.Builder) {
							exts.AddBytes(m.cookie)
						})
					})
				}
			}
			if len(m.keyShares) > 0 {
				// RFC 8446, Section 4.2.8
				if canCompressOuter(extensionKeyShare) {
					echOuterExts = append(echOuterExts, extensionKeyShare)
				} else {
					exts.AddUint16(extensionKeyShare)
					exts.AddUint16LengthPrefixed(func(exts *cryptobyte.Builder) {
						exts.AddUint16LengthPrefixed(func(exts *cryptobyte.Builder) {
							for _, ks := range m.keyShares {
								exts.AddUint16(uint16(ks.group))
								exts.AddUint16LengthPrefixed(func(exts *cryptobyte.Builder) {
									exts.AddBytes(ks.data)
								})
							}
						})
					})
				}
			}
			if len(m.pskModes) > 0 {
				// RFC 8446, Section 4.2.9
				if canCompressOuter(extensionPSKModes) {
					echOuterExts = append(echOuterExts, extensionPSKModes)
				} else {
					exts.AddUint16(extensionPSKModes)
					exts.AddUint16LengthPrefixed(func(exts *cryptobyte.Builder) {
						exts.AddUint8LengthPrefixed(func(exts *cryptobyte.Builder) {
							exts.AddBytes(m.pskModes)
						})
					})
				}
			}
			// [uTLS SECTION BEGIN]
			// reorder OuterExtensions according to their order in the spec
			if echInner && outerExts != nil {
				var reorderedBuf [16]uint16
				echOuterExtsReordered := reorderedBuf[:0]
				for _, ext := range outerExts {
					if slices.Contains(echOuterExts, ext) {
						echOuterExtsReordered = append(echOuterExtsReordered, ext)
					}
				}
				echOuterExts = echOuterExtsReordered
			}
			// [uTLS SECTION END]
			if len(echOuterExts) > 0 && echInner {
				exts.AddUint16(extensionECHOuterExtensions)
				exts.AddUint16LengthPrefixed(func(exts *cryptobyte.Builder) {
					exts.AddUint8LengthPrefixed(func(exts *cryptobyte.Builder) {
						for _, e := range echOuterExts {
							exts.AddUint16(e)
						}
					})
				})
			}
			if len(m.pskIdentities) > 0 { // pre_shared_key must be the last extension
				// RFC 8446, Section 4.2.11
				exts.AddUint16(extensionPreSharedKey)
				exts.AddUint16LengthPrefixed(func(exts *cryptobyte.Builder) {
					exts.AddUint16LengthPrefixed(func(exts *cryptobyte.Builder) {
						for _, psk := range m.pskIdentities {
							exts.AddUint16LengthPrefixed(func(exts *cryptobyte.Builder) {
								exts.AddBytes(psk.label)
							})
							exts.AddUint32(psk.obfuscatedTicketAge)
						}
					})
					exts.AddUint16LengthPrefixed(func(exts *cryptobyte.Builder) {
						for _, binder := range m.pskBinders {
							exts.AddUint8LengthPrefixed(func(exts *cryptobyte.Builder) {
								exts.AddBytes(binder)
							})
						}
					})
				})
			}
			if extBytes, err := exts.Bytes(); err == nil && len(extBytes) == 2 {
				emptyExts = true
			}
		})
		if emptyExts {
			body.Unwrite(2)
		}
	})

	return nil
}

func (m *clientHelloMsg) marshaledSize() int {
	if m.original != nil {
		return len(m.original)
	}
	size := 4 + 2 + 32 + 1 + len(m.sessionId) + 2 + 2*len(m.cipherSuites) + 1 + len(m.compressionMethods) + 2
	if len(m.serverName) > 0 {
		size += 9 + len(m.serverName)
	}
	if len(m.supportedPoints) > 0 {
		size += 5 + len(m.supportedPoints)
	}
	if m.ticketSupported {
		size += 4 + len(m.sessionTicket)
	}
	if m.secureRenegotiationSupported {
		size += 5 + len(m.secureRenegotiation)
	}
	if m.extendedMasterSecret {
		size += 4
	}
	if m.scts {
		size += 4
	}
	if m.earlyData {
		size += 4
	}
	if m.quicTransportParameters != nil {
		size += 4 + len(m.quicTransportParameters)
	}
	if len(m.encryptedClientHello) > 0 {
		size += 4 + len(m.encryptedClientHello)
	}
	if m.ocspStapling {
		size += 9
	}
	if len(m.supportedCurves) > 0 {
		size += 6 + 2*len(m.supportedCurves)
	}
	if len(m.supportedSignatureAlgorithms) > 0 {
		size += 6 + 2*len(m.supportedSignatureAlgorithms)
	}
	if len(m.supportedSignatureAlgorithmsCert) > 0 {
		size += 6 + 2*len(m.supportedSignatureAlgorithmsCert)
	}
	if len(m.alpnProtocols) > 0 {
		size += 6
		for _, proto := range m.alpnProtocols {
			size += 1 + len(proto)
		}
	}
	if len(m.supportedVersions) > 0 {
		size += 5 + 2*len(m.supportedVersions)
	}
	if len(m.cookie) > 0 {
		size += 6 + len(m.cookie)
	}
	if len(m.keyShares) > 0 {
		size += 6
		for _, ks := range m.keyShares {
			size += 4 + len(ks.data)
		}
	}
	if len(m.pskModes) > 0 {
		size += 5 + len(m.pskModes)
	}
	if len(m.pskIdentities) > 0 {
		size += 8
		for _, psk := range m.pskIdentities {
			size += 6 + len(psk.label)
		}
		for _, binder := range m.pskBinders {
			size += 1 + len(binder)
		}
	}
	return size
}

func (m *clientHelloMsg) marshal() ([]byte, error) {
	if m.original != nil {
		return m.original, nil
	}
	var b cryptobyte.Builder
	if err := m.marshalTo(&b); err != nil {
		return nil, err
	}
	return b.Bytes()
}

// marshalTo writes the ClientHello message to the given builder.
// When called from writeHandshakeRecord (the hot path), b is backed by a
// pooled buffer with pre-allocated capacity, achieving zero-allocation.
func (m *clientHelloMsg) marshalTo(b *cryptobyte.Builder) error {
	if m.original != nil {
		b.AddBytes(m.original)
		return nil
	}
	return m.marshalMsgReorderOuterExtsTo(b, false, nil)
}

// marshalWithoutBinders returns the ClientHello through the
// PreSharedKeyExtension.identities field, according to RFC 8446, Section
// 4.2.11.2. Note that m.pskBinders must be set to slices of the correct length.
func (m *clientHelloMsg) marshalWithoutBinders() ([]byte, error) {
	bindersLen := 2 // uint16 length prefix
	for _, binder := range m.pskBinders {
		bindersLen += 1 // uint8 length prefix
		bindersLen += len(binder)
	}

	var fullMessage []byte
	if m.original != nil {
		fullMessage = m.original
	} else {
		var err error
		fullMessage, err = m.marshal()
		if err != nil {
			return nil, err
		}
	}
	if len(fullMessage) < bindersLen {
		return nil, errors.New("tls: internal error: ClientHello shorter than PSK binders")
	}
	return fullMessage[:len(fullMessage)-bindersLen], nil
}

// updateBinders updates the m.pskBinders field. The supplied binders must have
// the same length as the current m.pskBinders.
func (m *clientHelloMsg) updateBinders(pskBinders [][]byte) error {
	if len(pskBinders) != len(m.pskBinders) {
		return errors.New("tls: internal error: pskBinders length mismatch")
	}
	for i := range m.pskBinders {
		if len(pskBinders[i]) != len(m.pskBinders[i]) {
			return errors.New("tls: internal error: pskBinders length mismatch")
		}
	}
	m.pskBinders = pskBinders

	return nil
}

func (m *clientHelloMsg) unmarshal(data []byte) bool {
	*m = clientHelloMsg{original: data}
	s := cryptobyte.String(data)

	if !s.Skip(4) || // message type and uint24 length field
		!s.ReadUint16(&m.vers) || !s.ReadBytes(&m.random, 32) ||
		!readUint8LengthPrefixed(&s, &m.sessionId) {
		return false
	}

	var cipherSuites cryptobyte.String
	if !s.ReadUint16LengthPrefixed(&cipherSuites) || len(cipherSuites)%2 != 0 {
		return false
	}
	m.cipherSuites = make([]uint16, 0, len(cipherSuites)/2)
	m.secureRenegotiationSupported = false
	for !cipherSuites.Empty() {
		var suite uint16
		if !cipherSuites.ReadUint16(&suite) {
			return false
		}
		if suite == scsvRenegotiation {
			m.secureRenegotiationSupported = true
		}
		m.cipherSuites = append(m.cipherSuites, suite)
	}

	if !readUint8LengthPrefixed(&s, &m.compressionMethods) {
		return false
	}

	if s.Empty() {
		// ClientHello is optionally followed by extension data
		return true
	}

	var extensions cryptobyte.String
	if !s.ReadUint16LengthPrefixed(&extensions) || !s.Empty() {
		return false
	}

	if !extensions.Empty() {
		m.extensions = make([]uint16, 0, 16)
	}
	var seenExts extSet
	for !extensions.Empty() {
		var extension uint16
		var extData cryptobyte.String
		if !extensions.ReadUint16(&extension) ||
			!extensions.ReadUint16LengthPrefixed(&extData) {
			return false
		}

		if !seenExts.add(extension) {
			return false
		}
		m.extensions = append(m.extensions, extension)

		switch extension {
		case extensionServerName:
			// RFC 6066, Section 3
			var nameList cryptobyte.String
			if !extData.ReadUint16LengthPrefixed(&nameList) || nameList.Empty() {
				return false
			}
			for !nameList.Empty() {
				var nameType uint8
				var serverName cryptobyte.String
				if !nameList.ReadUint8(&nameType) ||
					!nameList.ReadUint16LengthPrefixed(&serverName) ||
					serverName.Empty() {
					return false
				}
				if nameType != 0 {
					continue
				}
				if len(m.serverName) != 0 {
					// Multiple names of the same name_type are prohibited.
					return false
				}
				m.serverName = string(serverName)
				// An SNI value may not include a trailing dot.
				if strings.HasSuffix(m.serverName, ".") {
					return false
				}
			}
		case extensionStatusRequest:
			// RFC 4366, Section 3.6
			var statusType uint8
			var ignored cryptobyte.String
			if !extData.ReadUint8(&statusType) ||
				!extData.ReadUint16LengthPrefixed(&ignored) ||
				!extData.ReadUint16LengthPrefixed(&ignored) {
				return false
			}
			m.ocspStapling = statusType == statusTypeOCSP
		case extensionSupportedCurves:
			// RFC 4492, sections 5.1.1 and RFC 8446, Section 4.2.7
			var curves cryptobyte.String
			if !extData.ReadUint16LengthPrefixed(&curves) || curves.Empty() || len(curves)%2 != 0 {
				return false
			}
			m.supportedCurves = make([]CurveID, 0, len(curves)/2)
			for !curves.Empty() {
				var curve uint16
				if !curves.ReadUint16(&curve) {
					return false
				}
				m.supportedCurves = append(m.supportedCurves, CurveID(curve))
			}
		case extensionSupportedPoints:
			// RFC 4492, Section 5.1.2
			if !readUint8LengthPrefixed(&extData, &m.supportedPoints) ||
				len(m.supportedPoints) == 0 {
				return false
			}
		case extensionSessionTicket:
			// RFC 5077, Section 3.2
			m.ticketSupported = true
			extData.ReadBytes(&m.sessionTicket, len(extData))
		case extensionSignatureAlgorithms:
			// RFC 5246, Section 7.4.1.4.1
			var sigAndAlgs cryptobyte.String
			if !extData.ReadUint16LengthPrefixed(&sigAndAlgs) || sigAndAlgs.Empty() || len(sigAndAlgs)%2 != 0 {
				return false
			}
			m.supportedSignatureAlgorithms = make([]SignatureScheme, 0, len(sigAndAlgs)/2)
			for !sigAndAlgs.Empty() {
				var sigAndAlg uint16
				if !sigAndAlgs.ReadUint16(&sigAndAlg) {
					return false
				}
				m.supportedSignatureAlgorithms = append(
					m.supportedSignatureAlgorithms, SignatureScheme(sigAndAlg))
			}
		case extensionSignatureAlgorithmsCert:
			// RFC 8446, Section 4.2.3
			var sigAndAlgs cryptobyte.String
			if !extData.ReadUint16LengthPrefixed(&sigAndAlgs) || sigAndAlgs.Empty() || len(sigAndAlgs)%2 != 0 {
				return false
			}
			m.supportedSignatureAlgorithmsCert = make([]SignatureScheme, 0, len(sigAndAlgs)/2)
			for !sigAndAlgs.Empty() {
				var sigAndAlg uint16
				if !sigAndAlgs.ReadUint16(&sigAndAlg) {
					return false
				}
				m.supportedSignatureAlgorithmsCert = append(
					m.supportedSignatureAlgorithmsCert, SignatureScheme(sigAndAlg))
			}
		case extensionRenegotiationInfo:
			// RFC 5746, Section 3.2
			if !readUint8LengthPrefixed(&extData, &m.secureRenegotiation) {
				return false
			}
			m.secureRenegotiationSupported = true
		case extensionExtendedMasterSecret:
			// RFC 7627
			m.extendedMasterSecret = true
		case extensionALPN:
			// RFC 7301, Section 3.1
			var protoList cryptobyte.String
			if !extData.ReadUint16LengthPrefixed(&protoList) || protoList.Empty() {
				return false
			}
			m.alpnProtocols = make([]string, 0, 2)
			for !protoList.Empty() {
				var proto cryptobyte.String
				if !protoList.ReadUint8LengthPrefixed(&proto) || proto.Empty() {
					return false
				}
				m.alpnProtocols = append(m.alpnProtocols, string(proto))
			}
		case extensionSCT:
			// RFC 6962, Section 3.3.1
			m.scts = true
		case extensionSupportedVersions:
			// RFC 8446, Section 4.2.1
			var versList cryptobyte.String
			if !extData.ReadUint8LengthPrefixed(&versList) || versList.Empty() || len(versList)%2 != 0 {
				return false
			}
			m.supportedVersions = make([]uint16, 0, len(versList)/2)
			for !versList.Empty() {
				var vers uint16
				if !versList.ReadUint16(&vers) {
					return false
				}
				m.supportedVersions = append(m.supportedVersions, vers)
			}
		case extensionCookie:
			// RFC 8446, Section 4.2.2
			if !readUint16LengthPrefixed(&extData, &m.cookie) ||
				len(m.cookie) == 0 {
				return false
			}
		case extensionKeyShare:
			// RFC 8446, Section 4.2.8
			var clientShares cryptobyte.String
			if !extData.ReadUint16LengthPrefixed(&clientShares) {
				return false
			}
			if !clientShares.Empty() {
				m.keyShares = make([]keyShare, 0, 2)
			}
			for !clientShares.Empty() {
				var ks keyShare
				if !clientShares.ReadUint16((*uint16)(&ks.group)) ||
					!readUint16LengthPrefixed(&clientShares, &ks.data) ||
					len(ks.data) == 0 {
					return false
				}
				m.keyShares = append(m.keyShares, ks)
			}
		case extensionEarlyData:
			// RFC 8446, Section 4.2.10
			m.earlyData = true
		case extensionPSKModes:
			// RFC 8446, Section 4.2.9
			if !readUint8LengthPrefixed(&extData, &m.pskModes) {
				return false
			}
		case extensionQUICTransportParameters:
			m.quicTransportParameters = make([]byte, len(extData))
			if !extData.CopyBytes(m.quicTransportParameters) {
				return false
			}
		case extensionPreSharedKey:
			// RFC 8446, Section 4.2.11
			if !extensions.Empty() {
				return false // pre_shared_key must be the last extension
			}
			var identities cryptobyte.String
			if !extData.ReadUint16LengthPrefixed(&identities) || identities.Empty() {
				return false
			}
			for !identities.Empty() {
				var psk pskIdentity
				if !readUint16LengthPrefixed(&identities, &psk.label) ||
					!identities.ReadUint32(&psk.obfuscatedTicketAge) ||
					len(psk.label) == 0 {
					return false
				}
				m.pskIdentities = append(m.pskIdentities, psk)
			}
			var binders cryptobyte.String
			if !extData.ReadUint16LengthPrefixed(&binders) || binders.Empty() {
				return false
			}
			for !binders.Empty() {
				var binder []byte
				if !readUint8LengthPrefixed(&binders, &binder) ||
					len(binder) == 0 {
					return false
				}
				m.pskBinders = append(m.pskBinders, binder)
			}
		case extensionEncryptedClientHello:
			if !extData.ReadBytes(&m.encryptedClientHello, len(extData)) {
				return false
			}
		default:
			// Ignore unknown extensions.
			continue
		}

		if !extData.Empty() {
			return false
		}
	}

	return true
}

func (m *clientHelloMsg) originalBytes() []byte {
	return m.original
}

func (m *clientHelloMsg) clone() *clientHelloMsg {
	return &clientHelloMsg{
		original:                         slices.Clone(m.original),
		vers:                             m.vers,
		random:                           slices.Clone(m.random),
		sessionId:                        slices.Clone(m.sessionId),
		cipherSuites:                     slices.Clone(m.cipherSuites),
		compressionMethods:               slices.Clone(m.compressionMethods),
		serverName:                       m.serverName,
		ocspStapling:                     m.ocspStapling,
		supportedCurves:                  slices.Clone(m.supportedCurves),
		supportedPoints:                  slices.Clone(m.supportedPoints),
		ticketSupported:                  m.ticketSupported,
		sessionTicket:                    slices.Clone(m.sessionTicket),
		supportedSignatureAlgorithms:     slices.Clone(m.supportedSignatureAlgorithms),
		supportedSignatureAlgorithmsCert: slices.Clone(m.supportedSignatureAlgorithmsCert),
		secureRenegotiationSupported:     m.secureRenegotiationSupported,
		secureRenegotiation:              slices.Clone(m.secureRenegotiation),
		extendedMasterSecret:             m.extendedMasterSecret,
		alpnProtocols:                    slices.Clone(m.alpnProtocols),
		scts:                             m.scts,
		supportedVersions:                slices.Clone(m.supportedVersions),
		cookie:                           slices.Clone(m.cookie),
		keyShares:                        slices.Clone(m.keyShares),
		earlyData:                        m.earlyData,
		pskModes:                         slices.Clone(m.pskModes),
		pskIdentities:                    slices.Clone(m.pskIdentities),
		pskBinders:                       slices.Clone(m.pskBinders),
		quicTransportParameters:          slices.Clone(m.quicTransportParameters),
		encryptedClientHello:             slices.Clone(m.encryptedClientHello),
	}
}

type serverHelloMsg struct {
	original                     []byte
	vers                         uint16
	random                       []byte
	randomBuf                    [32]byte
	sessionId                    []byte
	cipherSuite                  uint16
	compressionMethod            uint8
	ocspStapling                 bool
	ticketSupported              bool
	secureRenegotiationSupported bool
	secureRenegotiation          []byte
	extendedMasterSecret         bool
	alpnProtocol                 string
	scts                         [][]byte
	supportedVersion             uint16
	serverShare                  keyShare
	selectedIdentityPresent      bool
	selectedIdentity             uint16
	supportedPoints              []uint8
	encryptedClientHello         []byte
	serverNameAck                bool

	// HelloRetryRequest extensions
	cookie        []byte
	selectedGroup CurveID

	// [uTLS]
	nextProtoNeg bool
	nextProtos   []string
}

func (m *serverHelloMsg) marshaledSize() int {
	n := 4 + 2 + 32 + 1 + len(m.sessionId) + 2 + 1 + 2 + 64 +
		len(m.secureRenegotiation) + len(m.alpnProtocol) +
		len(m.serverShare.data) + len(m.cookie) + len(m.encryptedClientHello) +
		len(m.supportedPoints)
	for _, sct := range m.scts {
		n += 2 + len(sct)
	}
	for _, p := range m.nextProtos {
		n += 1 + len(p)
	}
	return n
}

func (m *serverHelloMsg) marshalTo(b *cryptobyte.Builder) error {
	b.AddUint8(typeServerHello)
	b.AddUint24LengthPrefixed(func(body *cryptobyte.Builder) {
		body.AddUint16(m.vers)
		addBytesWithLength(body, m.random, 32)
		body.AddUint8LengthPrefixed(func(body *cryptobyte.Builder) {
			body.AddBytes(m.sessionId)
		})
		body.AddUint16(m.cipherSuite)
		body.AddUint8(m.compressionMethod)

		// Extensions built directly into b (zero-alloc).
		// RFC 5246, Section 7.4.1.4 forbids an empty extensions vector;
		// unwind the 2-byte length prefix if no extension was written.
		var emptyExts bool
		body.AddUint16LengthPrefixed(func(exts *cryptobyte.Builder) {
			if m.ocspStapling {
				exts.AddUint16(extensionStatusRequest)
				exts.AddUint16(0) // empty extension_data
			}
			if m.ticketSupported {
				exts.AddUint16(extensionSessionTicket)
				exts.AddUint16(0) // empty extension_data
			}
			if m.secureRenegotiationSupported {
				exts.AddUint16(extensionRenegotiationInfo)
				exts.AddUint16LengthPrefixed(func(exts *cryptobyte.Builder) {
					exts.AddUint8LengthPrefixed(func(exts *cryptobyte.Builder) {
						exts.AddBytes(m.secureRenegotiation)
					})
				})
			}
			if m.extendedMasterSecret {
				exts.AddUint16(extensionExtendedMasterSecret)
				exts.AddUint16(0) // empty extension_data
			}
			if len(m.alpnProtocol) > 0 {
				exts.AddUint16(extensionALPN)
				exts.AddUint16LengthPrefixed(func(exts *cryptobyte.Builder) {
					exts.AddUint16LengthPrefixed(func(exts *cryptobyte.Builder) {
						exts.AddUint8LengthPrefixed(func(exts *cryptobyte.Builder) {
							exts.AddBytes([]byte(m.alpnProtocol))
						})
					})
				})
			}
			if len(m.scts) > 0 {
				exts.AddUint16(extensionSCT)
				exts.AddUint16LengthPrefixed(func(exts *cryptobyte.Builder) {
					exts.AddUint16LengthPrefixed(func(exts *cryptobyte.Builder) {
						for _, sct := range m.scts {
							exts.AddUint16LengthPrefixed(func(exts *cryptobyte.Builder) {
								exts.AddBytes(sct)
							})
						}
					})
				})
			}
			if m.supportedVersion != 0 {
				exts.AddUint16(extensionSupportedVersions)
				exts.AddUint16LengthPrefixed(func(exts *cryptobyte.Builder) {
					exts.AddUint16(m.supportedVersion)
				})
			}
			if m.serverShare.group != 0 {
				exts.AddUint16(extensionKeyShare)
				exts.AddUint16LengthPrefixed(func(exts *cryptobyte.Builder) {
					exts.AddUint16(uint16(m.serverShare.group))
					exts.AddUint16LengthPrefixed(func(exts *cryptobyte.Builder) {
						exts.AddBytes(m.serverShare.data)
					})
				})
			}
			if m.selectedIdentityPresent {
				exts.AddUint16(extensionPreSharedKey)
				exts.AddUint16LengthPrefixed(func(exts *cryptobyte.Builder) {
					exts.AddUint16(m.selectedIdentity)
				})
			}

			if len(m.cookie) > 0 {
				exts.AddUint16(extensionCookie)
				exts.AddUint16LengthPrefixed(func(exts *cryptobyte.Builder) {
					exts.AddUint16LengthPrefixed(func(exts *cryptobyte.Builder) {
						exts.AddBytes(m.cookie)
					})
				})
			}
			if m.selectedGroup != 0 {
				exts.AddUint16(extensionKeyShare)
				exts.AddUint16LengthPrefixed(func(exts *cryptobyte.Builder) {
					exts.AddUint16(uint16(m.selectedGroup))
				})
			}
			if len(m.supportedPoints) > 0 {
				exts.AddUint16(extensionSupportedPoints)
				exts.AddUint16LengthPrefixed(func(exts *cryptobyte.Builder) {
					exts.AddUint8LengthPrefixed(func(exts *cryptobyte.Builder) {
						exts.AddBytes(m.supportedPoints)
					})
				})
			}
			if len(m.encryptedClientHello) > 0 {
				exts.AddUint16(extensionEncryptedClientHello)
				exts.AddUint16LengthPrefixed(func(exts *cryptobyte.Builder) {
					exts.AddBytes(m.encryptedClientHello)
				})
			}
			if m.serverNameAck {
				exts.AddUint16(extensionServerName)
				exts.AddUint16(0)
			}

			if extBytes, err := exts.Bytes(); err == nil && len(extBytes) == 2 {
				emptyExts = true
			}
		})
		if emptyExts {
			body.Unwrite(2)
		}
	})

	return nil
}

func (m *serverHelloMsg) marshal() ([]byte, error) {
	var b cryptobyte.Builder
	if err := m.marshalTo(&b); err != nil {
		return nil, err
	}
	return b.Bytes()
}

func (m *serverHelloMsg) unmarshal(data []byte) bool {
	*m = serverHelloMsg{original: data}
	s := cryptobyte.String(data)

	if !s.Skip(4) || // message type and uint24 length field
		!s.ReadUint16(&m.vers) || !s.ReadBytes(&m.random, 32) ||
		!readUint8LengthPrefixed(&s, &m.sessionId) ||
		!s.ReadUint16(&m.cipherSuite) ||
		!s.ReadUint8(&m.compressionMethod) {
		return false
	}

	if s.Empty() {
		// ServerHello is optionally followed by extension data
		return true
	}

	var extensions cryptobyte.String
	if !s.ReadUint16LengthPrefixed(&extensions) || !s.Empty() {
		return false
	}

	var seenExts extSet
	for !extensions.Empty() {
		var extension uint16
		var extData cryptobyte.String
		if !extensions.ReadUint16(&extension) ||
			!extensions.ReadUint16LengthPrefixed(&extData) {
			return false
		}

		if !seenExts.add(extension) {
			return false
		}

		switch extension {
		case extensionStatusRequest:
			m.ocspStapling = true
		case extensionSessionTicket:
			m.ticketSupported = true
		// [UTLS] crypto/tls finally supports EMS! Now we don't do anything special here.
		// case utlsExtensionExtendedMasterSecret:
		// 	// No sanity check for this extension: pretending not to know it.
		// 	// if length > 0 {
		// 	// 	return false
		// 	// }
		// 	m.ems = true
		case extensionRenegotiationInfo:
			if !readUint8LengthPrefixed(&extData, &m.secureRenegotiation) {
				return false
			}
			m.secureRenegotiationSupported = true
		case extensionExtendedMasterSecret:
			m.extendedMasterSecret = true
		case extensionALPN:
			var protoList cryptobyte.String
			if !extData.ReadUint16LengthPrefixed(&protoList) || protoList.Empty() {
				return false
			}
			var proto cryptobyte.String
			if !protoList.ReadUint8LengthPrefixed(&proto) ||
				proto.Empty() || !protoList.Empty() {
				return false
			}
			m.alpnProtocol = internALPN(proto)
		case extensionSCT:
			var sctList cryptobyte.String
			if !extData.ReadUint16LengthPrefixed(&sctList) || sctList.Empty() {
				return false
			}
			for !sctList.Empty() {
				var sct []byte
				if !readUint16LengthPrefixed(&sctList, &sct) ||
					len(sct) == 0 {
					return false
				}
				m.scts = append(m.scts, sct)
			}
		case extensionSupportedVersions:
			if !extData.ReadUint16(&m.supportedVersion) {
				return false
			}
		case extensionCookie:
			if !readUint16LengthPrefixed(&extData, &m.cookie) ||
				len(m.cookie) == 0 {
				return false
			}
		case extensionKeyShare:
			// This extension has different formats in SH and HRR, accept either
			// and let the handshake logic decide. See RFC 8446, Section 4.2.8.
			if len(extData) == 2 {
				if !extData.ReadUint16((*uint16)(&m.selectedGroup)) {
					return false
				}
			} else {
				if !extData.ReadUint16((*uint16)(&m.serverShare.group)) ||
					!readUint16LengthPrefixed(&extData, &m.serverShare.data) {
					return false
				}
			}
		case extensionPreSharedKey:
			m.selectedIdentityPresent = true
			if !extData.ReadUint16(&m.selectedIdentity) {
				return false
			}
		case extensionSupportedPoints:
			// RFC 4492, Section 5.1.2
			if !readUint8LengthPrefixed(&extData, &m.supportedPoints) ||
				len(m.supportedPoints) == 0 {
				return false
			}
		case extensionEncryptedClientHello: // encrypted_client_hello
			m.encryptedClientHello = make([]byte, len(extData))
			if !extData.CopyBytes(m.encryptedClientHello) {
				return false
			}
		case extensionServerName:
			if len(extData) != 0 {
				return false
			}
			m.serverNameAck = true
		default:
			// Ignore unknown extensions.
			continue
		}

		if !extData.Empty() {
			return false
		}
	}

	return true
}

func (m *serverHelloMsg) originalBytes() []byte {
	return m.original
}

type encryptedExtensionsMsg struct {
	alpnProtocol            string
	quicTransportParameters []byte
	earlyData               bool
	echRetryConfigs         []byte

	utls utlsEncryptedExtensionsMsgExtraFields // [uTLS]
}

func (m *encryptedExtensionsMsg) marshaledSize() int {
	return 4 + 2 + 24 + len(m.alpnProtocol) + len(m.quicTransportParameters) + len(m.echRetryConfigs)
}

func (m *encryptedExtensionsMsg) marshalTo(b *cryptobyte.Builder) error {
	b.AddUint8(typeEncryptedExtensions)
	b.AddUint24LengthPrefixed(func(b *cryptobyte.Builder) {
		b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
			if len(m.alpnProtocol) > 0 {
				b.AddUint16(extensionALPN)
				b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
					b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
						b.AddUint8LengthPrefixed(func(b *cryptobyte.Builder) {
							b.AddBytes([]byte(m.alpnProtocol))
						})
					})
				})
			}
			if m.quicTransportParameters != nil { // marshal zero-length parameters when present
				// draft-ietf-quic-tls-32, Section 8.2
				b.AddUint16(extensionQUICTransportParameters)
				b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
					b.AddBytes(m.quicTransportParameters)
				})
			}
			if m.earlyData {
				// RFC 8446, Section 4.2.10
				b.AddUint16(extensionEarlyData)
				b.AddUint16(0) // empty extension_data
			}
			if len(m.echRetryConfigs) > 0 {
				b.AddUint16(extensionEncryptedClientHello)
				b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
					b.AddBytes(m.echRetryConfigs)
				})
			}
		})
	})
	return nil
}

func (m *encryptedExtensionsMsg) marshal() ([]byte, error) {
	var b cryptobyte.Builder
	if err := m.marshalTo(&b); err != nil {
		return nil, err
	}
	return b.Bytes()
}

func (m *encryptedExtensionsMsg) unmarshal(data []byte) bool {
	*m = encryptedExtensionsMsg{}
	s := cryptobyte.String(data)

	var extensions cryptobyte.String
	if !s.Skip(4) || // message type and uint24 length field
		!s.ReadUint16LengthPrefixed(&extensions) || !s.Empty() {
		return false
	}

	var seen extSet
	for !extensions.Empty() {
		var extension uint16
		var extData cryptobyte.String
		if !extensions.ReadUint16(&extension) ||
			!extensions.ReadUint16LengthPrefixed(&extData) {
			return false
		}
		if !seen.add(extension) {
			return false
		}

		switch extension {
		case extensionALPN:
			var protoList cryptobyte.String
			if !extData.ReadUint16LengthPrefixed(&protoList) || protoList.Empty() {
				return false
			}
			var proto cryptobyte.String
			if !protoList.ReadUint8LengthPrefixed(&proto) ||
				proto.Empty() || !protoList.Empty() {
				return false
			}
			m.alpnProtocol = internALPN(proto)
		case extensionQUICTransportParameters:
			m.quicTransportParameters = make([]byte, len(extData))
			if !extData.CopyBytes(m.quicTransportParameters) {
				return false
			}
		case extensionEarlyData:
			// RFC 8446, Section 4.2.10
			m.earlyData = true
		case extensionEncryptedClientHello:
			m.echRetryConfigs = make([]byte, len(extData))
			if !extData.CopyBytes(m.echRetryConfigs) {
				return false
			}
		default:
			// [UTLS SECTION START]
			if !m.utlsUnmarshal(extension, extData) {
				return false // return false when ERROR
			}
			// [UTLS SECTION END]
			// Ignore unknown extensions.
			continue
		}

		if !extData.Empty() {
			return false
		}
	}

	return true
}

type endOfEarlyDataMsg struct{}

func (m *endOfEarlyDataMsg) marshalTo(b *cryptobyte.Builder) error {
	b.AddUint8(typeEndOfEarlyData)
	b.AddUint24(0)
	return nil
}

func (m *endOfEarlyDataMsg) marshal() ([]byte, error) {
	var b cryptobyte.Builder
	if err := m.marshalTo(&b); err != nil {
		return nil, err
	}
	return b.Bytes()
}

func (m *endOfEarlyDataMsg) unmarshal(data []byte) bool {
	return len(data) == 4
}

type keyUpdateMsg struct {
	updateRequested bool
}

func (m *keyUpdateMsg) marshalTo(b *cryptobyte.Builder) error {
	b.AddUint8(typeKeyUpdate)
	b.AddUint24LengthPrefixed(func(b *cryptobyte.Builder) {
		if m.updateRequested {
			b.AddUint8(1)
		} else {
			b.AddUint8(0)
		}
	})
	return nil
}

func (m *keyUpdateMsg) marshal() ([]byte, error) {
	var b cryptobyte.Builder
	if err := m.marshalTo(&b); err != nil {
		return nil, err
	}
	return b.Bytes()
}

func (m *keyUpdateMsg) unmarshal(data []byte) bool {
	s := cryptobyte.String(data)

	var updateRequested uint8
	if !s.Skip(4) || // message type and uint24 length field
		!s.ReadUint8(&updateRequested) || !s.Empty() {
		return false
	}
	switch updateRequested {
	case 0:
		m.updateRequested = false
	case 1:
		m.updateRequested = true
	default:
		return false
	}
	return true
}

type newSessionTicketMsgTLS13 struct {
	lifetime     uint32
	ageAdd       uint32
	nonce        []byte
	label        []byte
	maxEarlyData uint32
}

func (m *newSessionTicketMsgTLS13) marshaledSize() int {
	return 4 + 8 + 1 + len(m.nonce) + 2 + len(m.label) + 2 + 8
}

func (m *newSessionTicketMsgTLS13) marshalTo(b *cryptobyte.Builder) error {
	b.AddUint8(typeNewSessionTicket)
	b.AddUint24LengthPrefixed(func(b *cryptobyte.Builder) {
		b.AddUint32(m.lifetime)
		b.AddUint32(m.ageAdd)
		b.AddUint8LengthPrefixed(func(b *cryptobyte.Builder) {
			b.AddBytes(m.nonce)
		})
		b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
			b.AddBytes(m.label)
		})

		b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
			if m.maxEarlyData > 0 {
				b.AddUint16(extensionEarlyData)
				b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
					b.AddUint32(m.maxEarlyData)
				})
			}
		})
	})
	return nil
}

func (m *newSessionTicketMsgTLS13) marshal() ([]byte, error) {
	var b cryptobyte.Builder
	if err := m.marshalTo(&b); err != nil {
		return nil, err
	}
	return b.Bytes()
}

func (m *newSessionTicketMsgTLS13) unmarshal(data []byte) bool {
	*m = newSessionTicketMsgTLS13{}
	s := cryptobyte.String(data)

	var extensions cryptobyte.String
	if !s.Skip(4) || // message type and uint24 length field
		!s.ReadUint32(&m.lifetime) ||
		!s.ReadUint32(&m.ageAdd) ||
		!readUint8LengthPrefixed(&s, &m.nonce) ||
		!readUint16LengthPrefixed(&s, &m.label) ||
		!s.ReadUint16LengthPrefixed(&extensions) ||
		!s.Empty() {
		return false
	}

	for !extensions.Empty() {
		var extension uint16
		var extData cryptobyte.String
		if !extensions.ReadUint16(&extension) ||
			!extensions.ReadUint16LengthPrefixed(&extData) {
			return false
		}

		switch extension {
		case extensionEarlyData:
			if !extData.ReadUint32(&m.maxEarlyData) {
				return false
			}
		default:
			// Ignore unknown extensions.
			continue
		}

		if !extData.Empty() {
			return false
		}
	}

	return true
}

type certificateRequestMsgTLS13 struct {
	original                         []byte // [uTLS]
	ocspStapling                     bool
	scts                             bool
	supportedSignatureAlgorithms     []SignatureScheme
	supportedSignatureAlgorithmsCert []SignatureScheme
	certificateAuthorities           [][]byte
}

func (m *certificateRequestMsgTLS13) marshalTo(b *cryptobyte.Builder) error {
	b.AddUint8(typeCertificateRequest)
	b.AddUint24LengthPrefixed(func(b *cryptobyte.Builder) {
		// certificate_request_context (SHALL be zero length unless used for
		// post-handshake authentication)
		b.AddUint8(0)

		b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
			if m.ocspStapling {
				b.AddUint16(extensionStatusRequest)
				b.AddUint16(0) // empty extension_data
			}
			if m.scts {
				// RFC 8446, Section 4.4.2.1 makes no mention of
				// signed_certificate_timestamp in CertificateRequest, but
				// "Extensions in the Certificate message from the client MUST
				// correspond to extensions in the CertificateRequest message
				// from the server." and it appears in the table in Section 4.2.
				b.AddUint16(extensionSCT)
				b.AddUint16(0) // empty extension_data
			}
			if len(m.supportedSignatureAlgorithms) > 0 {
				b.AddUint16(extensionSignatureAlgorithms)
				b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
					b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
						for _, sigAlgo := range m.supportedSignatureAlgorithms {
							b.AddUint16(uint16(sigAlgo))
						}
					})
				})
			}
			if len(m.supportedSignatureAlgorithmsCert) > 0 {
				b.AddUint16(extensionSignatureAlgorithmsCert)
				b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
					b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
						for _, sigAlgo := range m.supportedSignatureAlgorithmsCert {
							b.AddUint16(uint16(sigAlgo))
						}
					})
				})
			}
			if len(m.certificateAuthorities) > 0 {
				b.AddUint16(extensionCertificateAuthorities)
				b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
					b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
						for _, ca := range m.certificateAuthorities {
							b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
								b.AddBytes(ca)
							})
						}
					})
				})
			}
		})
	})
	return nil
}

func (m *certificateRequestMsgTLS13) marshal() ([]byte, error) {
	var b cryptobyte.Builder
	if err := m.marshalTo(&b); err != nil {
		return nil, err
	}
	return b.Bytes()
}

func (m *certificateRequestMsgTLS13) unmarshal(data []byte) bool {
	*m = certificateRequestMsgTLS13{original: data} // [uTLS]
	s := cryptobyte.String(data)

	var context, extensions cryptobyte.String
	if !s.Skip(4) || // message type and uint24 length field
		!s.ReadUint8LengthPrefixed(&context) || !context.Empty() ||
		!s.ReadUint16LengthPrefixed(&extensions) ||
		!s.Empty() {
		return false
	}

	for !extensions.Empty() {
		var extension uint16
		var extData cryptobyte.String
		if !extensions.ReadUint16(&extension) ||
			!extensions.ReadUint16LengthPrefixed(&extData) {
			return false
		}

		switch extension {
		case extensionStatusRequest:
			m.ocspStapling = true
		case extensionSCT:
			m.scts = true
		case extensionSignatureAlgorithms:
			var sigAndAlgs cryptobyte.String
			if !extData.ReadUint16LengthPrefixed(&sigAndAlgs) || sigAndAlgs.Empty() {
				return false
			}
			for !sigAndAlgs.Empty() {
				var sigAndAlg uint16
				if !sigAndAlgs.ReadUint16(&sigAndAlg) {
					return false
				}
				m.supportedSignatureAlgorithms = append(
					m.supportedSignatureAlgorithms, SignatureScheme(sigAndAlg))
			}
		case extensionSignatureAlgorithmsCert:
			var sigAndAlgs cryptobyte.String
			if !extData.ReadUint16LengthPrefixed(&sigAndAlgs) || sigAndAlgs.Empty() {
				return false
			}
			for !sigAndAlgs.Empty() {
				var sigAndAlg uint16
				if !sigAndAlgs.ReadUint16(&sigAndAlg) {
					return false
				}
				m.supportedSignatureAlgorithmsCert = append(
					m.supportedSignatureAlgorithmsCert, SignatureScheme(sigAndAlg))
			}
		case extensionCertificateAuthorities:
			var auths cryptobyte.String
			if !extData.ReadUint16LengthPrefixed(&auths) || auths.Empty() {
				return false
			}
			for !auths.Empty() {
				var ca []byte
				if !readUint16LengthPrefixed(&auths, &ca) || len(ca) == 0 {
					return false
				}
				m.certificateAuthorities = append(m.certificateAuthorities, ca)
			}
		default:
			// Ignore unknown extensions.
			continue
		}

		if !extData.Empty() {
			return false
		}
	}

	return true
}

// [UTLS SECTION BEGINS]
func (m *certificateRequestMsgTLS13) originalBytes() []byte {
	return m.original
}

// [UTLS SECTION ENDS]

type certificateMsg struct {
	certificates [][]byte
}

func (m *certificateMsg) marshaledSize() int {
	size := 7 // 1B type + 3B msg len + 3B cert list len
	for _, slice := range m.certificates {
		size += 3 + len(slice)
	}
	return size
}

func (m *certificateMsg) marshalTo(b *cryptobyte.Builder) error {
	b.AddUint8(typeCertificate)
	b.AddUint24LengthPrefixed(func(b *cryptobyte.Builder) {
		b.AddUint24LengthPrefixed(func(b *cryptobyte.Builder) {
			for _, slice := range m.certificates {
				b.AddUint24LengthPrefixed(func(b *cryptobyte.Builder) {
					b.AddBytes(slice)
				})
			}
		})
	})
	return nil
}

func (m *certificateMsg) marshal() ([]byte, error) {
	var b cryptobyte.Builder
	if err := m.marshalTo(&b); err != nil {
		return nil, err
	}
	return b.Bytes()
}

func (m *certificateMsg) unmarshal(data []byte) bool {
	if len(data) < 7 {
		return false
	}

	certsLen := uint32(data[4])<<16 | uint32(data[5])<<8 | uint32(data[6])
	if uint32(len(data)) != certsLen+7 {
		return false
	}

	numCerts := 0
	d := data[7:]
	for certsLen > 0 {
		if len(d) < 4 {
			return false
		}
		certLen := uint32(d[0])<<16 | uint32(d[1])<<8 | uint32(d[2])
		if uint32(len(d)) < 3+certLen {
			return false
		}
		d = d[3+certLen:]
		certsLen -= 3 + certLen
		numCerts++
	}

	m.certificates = make([][]byte, numCerts)
	d = data[7:]
	for i := 0; i < numCerts; i++ {
		certLen := uint32(d[0])<<16 | uint32(d[1])<<8 | uint32(d[2])
		m.certificates[i] = d[3 : 3+certLen]
		d = d[3+certLen:]
	}

	return true
}

func internALPN(b []byte) string {
	switch string(b) {
	case "h2":
		return "h2"
	case "http/1.1":
		return "http/1.1"
	case "h3":
		return "h3"
	case "h3-29":
		return "h3-29"
	case "spdy/3.1":
		return "spdy/3.1"
	default:
		return string(b)
	}
}

type certificateMsgTLS13 struct {
	original     []byte
	certificate  Certificate
	certBuf      [4][]byte
	ocspStapling bool
	scts         bool
}

func (m *certificateMsgTLS13) marshaledSize() int {
	size := 8 // 1B type + 3B msg len + 1B context len + 3B cert list len
	for _, slice := range m.certificate.Certificate {
		size += 3 + len(slice) + 2 // cert len + cert + 2B extensions len
	}
	if m.ocspStapling && len(m.certificate.OCSPStaple) > 0 {
		size += 9 + len(m.certificate.OCSPStaple)
	}
	if m.scts && len(m.certificate.SignedCertificateTimestamps) > 0 {
		size += 6
		for _, sct := range m.certificate.SignedCertificateTimestamps {
			size += 2 + len(sct)
		}
	}
	return size + 16
}

func (m *certificateMsgTLS13) originalBytes() []byte {
	return m.original
}

func (m *certificateMsgTLS13) marshalTo(b *cryptobyte.Builder) error {
	b.AddUint8(typeCertificate)
	b.AddUint24LengthPrefixed(func(b *cryptobyte.Builder) {
		b.AddUint8(0) // certificate_request_context

		certificate := m.certificate
		if !m.ocspStapling {
			certificate.OCSPStaple = nil
		}
		if !m.scts {
			certificate.SignedCertificateTimestamps = nil
		}
		marshalCertificate(b, certificate)
	})
	return nil
}

func (m *certificateMsgTLS13) marshal() ([]byte, error) {
	var b cryptobyte.Builder
	if err := m.marshalTo(&b); err != nil {
		return nil, err
	}
	return b.Bytes()
}

func marshalCertificate(b *cryptobyte.Builder, certificate Certificate) {
	b.AddUint24LengthPrefixed(func(b *cryptobyte.Builder) {
		for i, cert := range certificate.Certificate {
			b.AddUint24LengthPrefixed(func(b *cryptobyte.Builder) {
				b.AddBytes(cert)
			})
			b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
				if i > 0 {
					// This library only supports OCSP and SCT for leaf certificates.
					return
				}
				if certificate.OCSPStaple != nil {
					b.AddUint16(extensionStatusRequest)
					b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
						b.AddUint8(statusTypeOCSP)
						b.AddUint24LengthPrefixed(func(b *cryptobyte.Builder) {
							b.AddBytes(certificate.OCSPStaple)
						})
					})
				}
				if certificate.SignedCertificateTimestamps != nil {
					b.AddUint16(extensionSCT)
					b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
						b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
							for _, sct := range certificate.SignedCertificateTimestamps {
								b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
									b.AddBytes(sct)
								})
							}
						})
					})
				}
			})
		}
	})
}

func (m *certificateMsgTLS13) unmarshal(data []byte) bool {
	*m = certificateMsgTLS13{original: data}
	m.certificate.Certificate = m.certBuf[:0]
	s := cryptobyte.String(data)

	var context cryptobyte.String
	if !s.Skip(4) || // message type and uint24 length field
		!s.ReadUint8LengthPrefixed(&context) || !context.Empty() ||
		!unmarshalCertificate(&s, &m.certificate) ||
		!s.Empty() {
		return false
	}

	m.scts = m.certificate.SignedCertificateTimestamps != nil
	m.ocspStapling = m.certificate.OCSPStaple != nil

	return true
}

func unmarshalCertificate(s *cryptobyte.String, certificate *Certificate) bool {
	var certList cryptobyte.String
	if !s.ReadUint24LengthPrefixed(&certList) {
		return false
	}
	if !certList.Empty() && certificate.Certificate == nil {
		certificate.Certificate = make([][]byte, 0, 4)
	}
	for !certList.Empty() {
		var cert []byte
		var extensions cryptobyte.String
		if !readUint24LengthPrefixed(&certList, &cert) ||
			!certList.ReadUint16LengthPrefixed(&extensions) {
			return false
		}
		certificate.Certificate = append(certificate.Certificate, cert)
		for !extensions.Empty() {
			var extension uint16
			var extData cryptobyte.String
			if !extensions.ReadUint16(&extension) ||
				!extensions.ReadUint16LengthPrefixed(&extData) {
				return false
			}
			if len(certificate.Certificate) > 1 {
				// This library only supports OCSP and SCT for leaf certificates.
				continue
			}

			switch extension {
			case extensionStatusRequest:
				var statusType uint8
				if !extData.ReadUint8(&statusType) || statusType != statusTypeOCSP ||
					!readUint24LengthPrefixed(&extData, &certificate.OCSPStaple) ||
					len(certificate.OCSPStaple) == 0 {
					return false
				}
			case extensionSCT:
				var sctList cryptobyte.String
				if !extData.ReadUint16LengthPrefixed(&sctList) || sctList.Empty() {
					return false
				}
				if certificate.SignedCertificateTimestamps == nil {
					certificate.SignedCertificateTimestamps = make([][]byte, 0, 3)
				}
				for !sctList.Empty() {
					var sct []byte
					if !readUint16LengthPrefixed(&sctList, &sct) ||
						len(sct) == 0 {
						return false
					}
					certificate.SignedCertificateTimestamps = append(
						certificate.SignedCertificateTimestamps, sct)
				}
			default:
				// Ignore unknown extensions.
				continue
			}

			if !extData.Empty() {
				return false
			}
		}
	}
	return true
}

type serverKeyExchangeMsg struct {
	key []byte
}

func (m *serverKeyExchangeMsg) marshaledSize() int {
	return 4 + len(m.key)
}

func (m *serverKeyExchangeMsg) marshalTo(b *cryptobyte.Builder) error {
	b.AddUint8(typeServerKeyExchange)
	b.AddUint24LengthPrefixed(func(b *cryptobyte.Builder) {
		b.AddBytes(m.key)
	})
	return nil
}

func (m *serverKeyExchangeMsg) marshal() ([]byte, error) {
	var b cryptobyte.Builder
	if err := m.marshalTo(&b); err != nil {
		return nil, err
	}
	return b.Bytes()
}

func (m *serverKeyExchangeMsg) unmarshal(data []byte) bool {
	if len(data) < 4 {
		return false
	}
	m.key = data[4:]
	return true
}

type certificateStatusMsg struct {
	response []byte
}

func (m *certificateStatusMsg) marshalTo(b *cryptobyte.Builder) error {
	b.AddUint8(typeCertificateStatus)
	b.AddUint24LengthPrefixed(func(b *cryptobyte.Builder) {
		b.AddUint8(statusTypeOCSP)
		b.AddUint24LengthPrefixed(func(b *cryptobyte.Builder) {
			b.AddBytes(m.response)
		})
	})
	return nil
}

func (m *certificateStatusMsg) marshal() ([]byte, error) {
	var b cryptobyte.Builder
	if err := m.marshalTo(&b); err != nil {
		return nil, err
	}
	return b.Bytes()
}

func (m *certificateStatusMsg) unmarshal(data []byte) bool {
	s := cryptobyte.String(data)

	var statusType uint8
	if !s.Skip(4) || // message type and uint24 length field
		!s.ReadUint8(&statusType) || statusType != statusTypeOCSP ||
		!readUint24LengthPrefixed(&s, &m.response) ||
		len(m.response) == 0 || !s.Empty() {
		return false
	}
	return true
}

type serverHelloDoneMsg struct{}

func (m *serverHelloDoneMsg) marshalTo(b *cryptobyte.Builder) error {
	b.AddUint8(typeServerHelloDone)
	b.AddUint24(0)
	return nil
}

func (m *serverHelloDoneMsg) marshal() ([]byte, error) {
	var b cryptobyte.Builder
	if err := m.marshalTo(&b); err != nil {
		return nil, err
	}
	return b.Bytes()
}

func (m *serverHelloDoneMsg) unmarshal(data []byte) bool {
	return len(data) == 4
}

type clientKeyExchangeMsg struct {
	ciphertext []byte
}

func (m *clientKeyExchangeMsg) marshaledSize() int {
	return 4 + len(m.ciphertext)
}

func (m *clientKeyExchangeMsg) marshalTo(b *cryptobyte.Builder) error {
	b.AddUint8(typeClientKeyExchange)
	b.AddUint24LengthPrefixed(func(b *cryptobyte.Builder) {
		b.AddBytes(m.ciphertext)
	})
	return nil
}

func (m *clientKeyExchangeMsg) marshal() ([]byte, error) {
	var b cryptobyte.Builder
	if err := m.marshalTo(&b); err != nil {
		return nil, err
	}
	return b.Bytes()
}

func (m *clientKeyExchangeMsg) unmarshal(data []byte) bool {
	if len(data) < 4 {
		return false
	}
	l := int(data[1])<<16 | int(data[2])<<8 | int(data[3])
	if l != len(data)-4 {
		return false
	}
	m.ciphertext = data[4:]
	return true
}

type finishedMsg struct {
	original   []byte
	verifyData []byte
}

func (m *finishedMsg) originalBytes() []byte {
	return m.original
}

func (m *finishedMsg) marshalTo(b *cryptobyte.Builder) error {
	b.AddUint8(typeFinished)
	b.AddUint24LengthPrefixed(func(b *cryptobyte.Builder) {
		b.AddBytes(m.verifyData)
	})
	return nil
}

func (m *finishedMsg) marshal() ([]byte, error) {
	var b cryptobyte.Builder
	if err := m.marshalTo(&b); err != nil {
		return nil, err
	}
	return b.Bytes()
}

func (m *finishedMsg) unmarshal(data []byte) bool {
	*m = finishedMsg{original: data}
	s := cryptobyte.String(data)
	return s.Skip(1) &&
		readUint24LengthPrefixed(&s, &m.verifyData) &&
		s.Empty()
}

type certificateRequestMsg struct {
	// hasSignatureAlgorithm indicates whether this message includes a list of
	// supported signature algorithms. This change was introduced with TLS 1.2.
	hasSignatureAlgorithm bool

	certificateTypes             []byte
	supportedSignatureAlgorithms []SignatureScheme
	certificateAuthorities       [][]byte
}

func (m *certificateRequestMsg) marshalTo(b *cryptobyte.Builder) error {
	// See RFC 4346, Section 7.4.4.
	b.AddUint8(typeCertificateRequest)
	b.AddUint24LengthPrefixed(func(b *cryptobyte.Builder) {
		b.AddUint8LengthPrefixed(func(b *cryptobyte.Builder) {
			b.AddBytes(m.certificateTypes)
		})
		if m.hasSignatureAlgorithm {
			b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
				for _, sigAlgo := range m.supportedSignatureAlgorithms {
					b.AddUint16(uint16(sigAlgo))
				}
			})
		}
		b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
			for _, ca := range m.certificateAuthorities {
				b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
					b.AddBytes(ca)
				})
			}
		})
	})
	return nil
}

func (m *certificateRequestMsg) marshal() ([]byte, error) {
	var b cryptobyte.Builder
	if err := m.marshalTo(&b); err != nil {
		return nil, err
	}
	return b.Bytes()
}

func (m *certificateRequestMsg) unmarshal(data []byte) bool {
	if len(data) < 5 {
		return false
	}

	length := uint32(data[1])<<16 | uint32(data[2])<<8 | uint32(data[3])
	if uint32(len(data))-4 != length {
		return false
	}

	numCertTypes := int(data[4])
	data = data[5:]
	if numCertTypes == 0 || len(data) <= numCertTypes {
		return false
	}

	m.certificateTypes = make([]byte, numCertTypes)
	if copy(m.certificateTypes, data) != numCertTypes {
		return false
	}

	data = data[numCertTypes:]

	if m.hasSignatureAlgorithm {
		if len(data) < 2 {
			return false
		}
		sigAndHashLen := uint16(data[0])<<8 | uint16(data[1])
		data = data[2:]
		if sigAndHashLen&1 != 0 {
			return false
		}
		if len(data) < int(sigAndHashLen) {
			return false
		}
		numSigAlgos := sigAndHashLen / 2
		m.supportedSignatureAlgorithms = make([]SignatureScheme, numSigAlgos)
		for i := range m.supportedSignatureAlgorithms {
			m.supportedSignatureAlgorithms[i] = SignatureScheme(data[0])<<8 | SignatureScheme(data[1])
			data = data[2:]
		}
	}

	if len(data) < 2 {
		return false
	}
	casLength := uint16(data[0])<<8 | uint16(data[1])
	data = data[2:]
	if len(data) < int(casLength) {
		return false
	}
	cas := make([]byte, casLength)
	copy(cas, data)
	data = data[casLength:]

	m.certificateAuthorities = nil
	for len(cas) > 0 {
		if len(cas) < 2 {
			return false
		}
		caLen := uint16(cas[0])<<8 | uint16(cas[1])
		cas = cas[2:]

		if len(cas) < int(caLen) {
			return false
		}

		m.certificateAuthorities = append(m.certificateAuthorities, cas[:caLen])
		cas = cas[caLen:]
	}

	return len(data) == 0
}

type certificateVerifyMsg struct {
	original              []byte
	hasSignatureAlgorithm bool // format change introduced in TLS 1.2
	signatureAlgorithm    SignatureScheme
	signature             []byte
}

func (m *certificateVerifyMsg) originalBytes() []byte {
	return m.original
}

func (m *certificateVerifyMsg) marshaledSize() int {
	return 4 + 4 + len(m.signature)
}

func (m *certificateVerifyMsg) marshalTo(b *cryptobyte.Builder) error {
	b.AddUint8(typeCertificateVerify)
	b.AddUint24LengthPrefixed(func(b *cryptobyte.Builder) {
		if m.hasSignatureAlgorithm {
			b.AddUint16(uint16(m.signatureAlgorithm))
		}
		b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
			b.AddBytes(m.signature)
		})
	})
	return nil
}

func (m *certificateVerifyMsg) marshal() ([]byte, error) {
	var b cryptobyte.Builder
	if err := m.marshalTo(&b); err != nil {
		return nil, err
	}
	return b.Bytes()
}

func (m *certificateVerifyMsg) unmarshal(data []byte) bool {
	m.original = data
	s := cryptobyte.String(data)

	if !s.Skip(4) { // message type and uint24 length field
		return false
	}
	if m.hasSignatureAlgorithm {
		if !s.ReadUint16((*uint16)(&m.signatureAlgorithm)) {
			return false
		}
	}
	return readUint16LengthPrefixed(&s, &m.signature) && s.Empty()
}

type newSessionTicketMsg struct {
	ticket []byte
}

func (m *newSessionTicketMsg) marshalTo(b *cryptobyte.Builder) error {
	// See RFC 5077, Section 3.3.
	b.AddUint8(typeNewSessionTicket)
	b.AddUint24LengthPrefixed(func(b *cryptobyte.Builder) {
		b.AddUint32(0) // ticket lifetime hint
		b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
			b.AddBytes(m.ticket)
		})
	})
	return nil
}

func (m *newSessionTicketMsg) marshal() ([]byte, error) {
	var b cryptobyte.Builder
	if err := m.marshalTo(&b); err != nil {
		return nil, err
	}
	return b.Bytes()
}

func (m *newSessionTicketMsg) unmarshal(data []byte) bool {
	if len(data) < 10 {
		return false
	}

	length := uint32(data[1])<<16 | uint32(data[2])<<8 | uint32(data[3])
	if uint32(len(data))-4 != length {
		return false
	}

	ticketLen := int(data[8])<<8 + int(data[9])
	if len(data)-10 != ticketLen {
		return false
	}

	m.ticket = data[10:]

	return true
}

type helloRequestMsg struct {
}

func (*helloRequestMsg) marshalTo(b *cryptobyte.Builder) error {
	b.AddUint8(typeHelloRequest)
	b.AddUint24(0)
	return nil
}

func (m *helloRequestMsg) marshal() ([]byte, error) {
	var b cryptobyte.Builder
	if err := m.marshalTo(&b); err != nil {
		return nil, err
	}
	return b.Bytes()
}

func (*helloRequestMsg) unmarshal(data []byte) bool {
	return len(data) == 4
}

type transcriptHash interface {
	Write([]byte) (int, error)
}

// transcriptMsg is a helper used to hash messages which are not hashed when
// they are read from, or written to, the wire. This is typically the case for
// messages which are either not sent, or need to be hashed out of order from
// when they are read/written.
//
// For most messages, the message is marshalled using their marshal method,
// since their wire representation is idempotent. For clientHelloMsg and
// serverHelloMsg, we store the original wire representation of the message and
// use that for hashing, since unmarshal/marshal are not idempotent due to
// extension ordering and other malleable fields, which may cause differences
// between what was received and what we marshal.
func transcriptMsg(msg handshakeMessage, h transcriptHash) error {
	if msgWithOrig, ok := msg.(handshakeMessageWithOriginalBytes); ok {
		if orig := msgWithOrig.originalBytes(); orig != nil {
			h.Write(orig)
			return nil
		}
	}

	if m, ok := msg.(*finishedMsg); ok && len(m.verifyData) <= 60 {
		buf := digest64Pool.Get().(*[64]byte)
		buf[0] = typeFinished
		buf[1] = 0
		buf[2] = 0
		buf[3] = byte(len(m.verifyData))
		copy(buf[4:], m.verifyData)
		h.Write(buf[:4+len(m.verifyData)])
		digest64Pool.Put(buf)
		return nil
	}

	bufSize := 2048
	if sm, ok := msg.(interface{ marshaledSize() int }); ok {
		bufSize = max(sm.marshaledSize(), 64)
	}
	buf := getBuf(bufSize)
	defer putBuf(buf)
	b := cryptobyte.GetBuilder(buf[:0])
	defer cryptobyte.PutBuilder(b)
	if err := msg.marshalTo(b); err != nil {
		return err
	}
	data, err := b.Bytes()
	if err != nil {
		return err
	}
	h.Write(data)
	return nil
}
