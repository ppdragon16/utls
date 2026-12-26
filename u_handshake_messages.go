// Copyright 2022 uTLS Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package tls

import (
	"bytes"

	"github.com/refraction-networking/utls/cryptobyte"
)

// Only implemented client-side, for server certificates.
// Alternate certificate message formats (https://datatracker.ietf.org/doc/html/rfc7250) are not
// supported.
// https://datatracker.ietf.org/doc/html/rfc8879
type utlsCompressedCertificateMsg struct {
	raw []byte

	algorithm                    uint16
	uncompressedLength           uint32 // uint24
	compressedCertificateMessage []byte
}

func (m *utlsCompressedCertificateMsg) marshaledSize() int {
	return 12 + len(m.compressedCertificateMessage)
}

func (m *utlsCompressedCertificateMsg) marshal() ([]byte, error) {
	if m.raw != nil {
		return m.raw, nil
	}

	var b cryptobyte.Builder
	if err := m.marshalTo(&b); err != nil {
		return nil, err
	}

	var err error
	m.raw, err = b.Bytes()
	return m.raw, err
}

func (m *utlsCompressedCertificateMsg) marshalTo(b *cryptobyte.Builder) error {
	b.AddUint8(utlsTypeCompressedCertificate)
	b.AddUint24LengthPrefixed(func(b *cryptobyte.Builder) {
		b.AddUint16(m.algorithm)
		b.AddUint24(m.uncompressedLength)
		b.AddUint24LengthPrefixed(func(b *cryptobyte.Builder) {
			b.AddBytes(m.compressedCertificateMessage)
		})
	})

	return nil
}

func (m *utlsCompressedCertificateMsg) originalBytes() []byte {
	return m.raw
}

func (m *utlsCompressedCertificateMsg) unmarshal(data []byte) bool {
	*m = utlsCompressedCertificateMsg{raw: data}
	s := cryptobyte.String(data)

	if !s.Skip(4) || // message type and uint24 length field
		!s.ReadUint16(&m.algorithm) ||
		!s.ReadUint24(&m.uncompressedLength) ||
		!readUint24LengthPrefixed(&s, &m.compressedCertificateMessage) ||
		!s.Empty() {
		return false
	}
	return true
}

type utlsEncryptedExtensionsMsgExtraFields struct {
	applicationSettings          []byte
	applicationSettingsCodepoint uint16
	customExtension              []byte
}

func (m *encryptedExtensionsMsg) utlsUnmarshal(extension uint16, extData cryptobyte.String) bool {
	switch extension {
	case utlsExtensionApplicationSettings, utlsExtensionApplicationSettingsNew:
		// Reject seeing both ALPS codepoints in the same EncryptedExtensions.
		if m.utls.applicationSettingsCodepoint != 0 {
			return false
		}
		m.utls.applicationSettingsCodepoint = extension
		m.utls.applicationSettings = bytes.Clone(extData)
	}
	return true // success/unknown extension
}

type utlsClientEncryptedExtensionsMsg struct {
	raw                          []byte
	applicationSettings          []byte
	applicationSettingsCodepoint uint16
	customExtension              []byte
}

func (m *utlsClientEncryptedExtensionsMsg) marshaledSize() int {
	size := 6 // type(1) + uint24 len(3) + uint16 ext list len(2)
	if m.applicationSettingsCodepoint != 0 {
		size += 4 + len(m.applicationSettings)
	}
	if len(m.customExtension) > 0 {
		size += 4 + len(m.customExtension)
	}
	return size
}

func (m *utlsClientEncryptedExtensionsMsg) marshal() (x []byte, err error) {
	if m.raw != nil {
		return m.raw, nil
	}

	var builder cryptobyte.Builder
	if err := m.marshalTo(&builder); err != nil {
		return nil, err
	}

	m.raw, err = builder.Bytes()
	return m.raw, err
}

func (m *utlsClientEncryptedExtensionsMsg) marshalTo(b *cryptobyte.Builder) error {
	b.AddUint8(typeEncryptedExtensions)
	b.AddUint24LengthPrefixed(func(body *cryptobyte.Builder) {
		body.AddUint16LengthPrefixed(func(extensions *cryptobyte.Builder) {
			if m.applicationSettingsCodepoint != 0 {
				extensions.AddUint16(m.applicationSettingsCodepoint)
				extensions.AddUint16LengthPrefixed(func(msg *cryptobyte.Builder) {
					msg.AddBytes(m.applicationSettings)
				})
			}
			if len(m.customExtension) > 0 {
				extensions.AddUint16(utlsFakeExtensionCustom)
				extensions.AddUint16LengthPrefixed(func(msg *cryptobyte.Builder) {
					msg.AddBytes(m.customExtension)
				})
			}
		})
	})

	return nil
}

func (m *utlsClientEncryptedExtensionsMsg) unmarshal(data []byte) bool {
	*m = utlsClientEncryptedExtensionsMsg{raw: data}
	s := cryptobyte.String(data)

	var extensions cryptobyte.String
	if !s.Skip(4) || // message type and uint24 length field
		!s.ReadUint16LengthPrefixed(&extensions) || !s.Empty() {
		return false
	}

	seenALPS := false
	for !extensions.Empty() {
		var extension uint16
		var extData cryptobyte.String
		if !extensions.ReadUint16(&extension) ||
			!extensions.ReadUint16LengthPrefixed(&extData) {
			return false
		}

		switch extension {
		case utlsExtensionApplicationSettings:
			fallthrough
		case utlsExtensionApplicationSettingsNew:
			if seenALPS {
				return false
			}
			seenALPS = true
			m.applicationSettingsCodepoint = extension
			m.applicationSettings = []byte(extData)
		default:
			// Unknown extensions are illegal in EncryptedExtensions.
			return false
		}
	}
	return true
}
