package tls

import (
	"crypto"
	"net"
	"testing"

	"github.com/refraction-networking/utls/cryptobyte"
)

func TestEncryptedExtensionsRejectsDuplicateAndDualALPS(t *testing.T) {
	// Duplicate ALPN extension must fail unmarshal.
	var b cryptobyte.Builder
	b.AddUint8(typeEncryptedExtensions)
	b.AddUint24LengthPrefixed(func(b *cryptobyte.Builder) {
		b.AddUint16LengthPrefixed(func(exts *cryptobyte.Builder) {
			for range 2 {
				exts.AddUint16(extensionALPN)
				exts.AddUint16LengthPrefixed(func(e *cryptobyte.Builder) {
					e.AddUint16LengthPrefixed(func(l *cryptobyte.Builder) {
						l.AddUint8LengthPrefixed(func(p *cryptobyte.Builder) { p.AddBytes([]byte("h2")) })
					})
				})
			}
		})
	})
	raw, err := b.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	var ee encryptedExtensionsMsg
	if ee.unmarshal(raw) {
		t.Fatalf("expected duplicate ALPN extension in EncryptedExtensions to fail unmarshal")
	}

	// Both ALPS 17513 and 17613 in the same EncryptedExtensions must fail unmarshal.
	var b2 cryptobyte.Builder
	b2.AddUint8(typeEncryptedExtensions)
	b2.AddUint24LengthPrefixed(func(b *cryptobyte.Builder) {
		b.AddUint16LengthPrefixed(func(exts *cryptobyte.Builder) {
			exts.AddUint16(utlsExtensionApplicationSettings)
			exts.AddUint16LengthPrefixed(func(*cryptobyte.Builder) {})
			exts.AddUint16(utlsExtensionApplicationSettingsNew)
			exts.AddUint16LengthPrefixed(func(*cryptobyte.Builder) {})
		})
	})
	raw2, err := b2.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	if ee.unmarshal(raw2) {
		t.Fatalf("expected dual ALPS extensions (17513+17613) in EncryptedExtensions to fail unmarshal")
	}
}

func TestUConnALPSRequiresOfferedALPNProtocol(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	uconn := UClient(c1, &Config{ServerName: "example.com"}, HelloChrome_133)
	if err := uconn.BuildHandshakeState(); err != nil {
		t.Fatalf("BuildHandshakeState: %v", err)
	}
	uconn.vers = VersionTLS13
	uconn.clientProtocol = "http/1.1" // Chrome 133 offers ALPS 17613 for ["h2"] only.

	hs := &clientHandshakeStateTLS13{c: uconn.Conn, uconn: uconn}
	ee := &encryptedExtensionsMsg{}
	ee.utls.applicationSettingsCodepoint = utlsExtensionApplicationSettingsNew
	if err := hs.utlsReadServerParameters(ee); err == nil {
		t.Fatalf("expected ALPS 17613 to be rejected for http/1.1 when only h2 was offered")
	}

	uconn.clientProtocol = "h2"
	if err := hs.utlsReadServerParameters(ee); err != nil {
		t.Fatalf("expected ALPS 17613 to succeed for offered h2 protocol, got %v", err)
	}

	// Empty SupportedProtocols in ApplicationSettingsExtension / ApplicationSettingsExtensionNew
	// must NOT enable offeredALPSMask or bypass the ALPN protocol check.
	for _, tc := range []struct {
		name      string
		ext       TLSExtension
		codepoint uint16
	}{
		{"old_empty", &ApplicationSettingsExtension{}, utlsExtensionApplicationSettings},
		{"new_empty", &ApplicationSettingsExtensionNew{}, utlsExtensionApplicationSettingsNew},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p1, p2 := net.Pipe()
			defer p1.Close()
			defer p2.Close()

			cu := UClient(p1, &Config{ServerName: "example.com"}, HelloCustom)
			cu.Extensions = []TLSExtension{tc.ext}
			if err := cu.ApplyConfig(); err != nil {
				t.Fatalf("ApplyConfig: %v", err)
			}
			cu.vers = VersionTLS13
			cu.clientProtocol = "http/1.1"

			chs := &clientHandshakeStateTLS13{c: cu.Conn, uconn: cu}
			cee := &encryptedExtensionsMsg{}
			cee.utls.applicationSettingsCodepoint = tc.codepoint
			if err := chs.utlsReadServerParameters(cee); err == nil {
				t.Fatalf("expected empty %s ALPS extension to reject server ALPS", tc.name)
			}
		})
	}
}

func TestUConnECHRejectsUnsolicitedCompressedCertificate(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	uconn := UClient(c1, &Config{ServerName: "example.com"}, HelloChrome_133)
	if err := uconn.BuildHandshakeState(); err != nil {
		t.Fatalf("BuildHandshakeState: %v", err)
	}
	uconn.echAccepted = true
	hs := &clientHandshakeStateTLS13{c: uconn.Conn, uconn: uconn}
	proc, buf, err := hs.utlsReadServerCertificate(&utlsCompressedCertificateMsg{})
	if err != nil || proc != nil || buf != nil {
		t.Fatalf("expected nil on ECH-accepted CompressedCertificate, got proc=%v buf=%v err=%v", proc, buf, err)
	}
}

func TestGetOutKeystreamRejectsNegativeLength(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	uconn := UClient(c1, &Config{ServerName: "example.com"}, HelloChrome_133)
	if _, err := uconn.GetOutKeystream(-1); err == nil {
		t.Fatalf("expected error for negative keystream length")
	}
}

func TestLoadSessionEmptyPeerCertificatesNoPanic(t *testing.T) {
	cache := NewLRUClientSessionCache(4)
	cache.Put("empty-certs.example.com", MakeClientSessionState(
		[]byte("ticket"), VersionTLS13, TLS_AES_128_GCM_SHA256, make([]byte, 32), nil, nil,
	))
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	conn := Client(c1, &Config{
		ServerName:         "empty-certs.example.com",
		ClientSessionCache: cache,
	})
	hello, _, _, err := conn.makeClientHello()
	if err != nil {
		t.Fatalf("makeClientHello: %v", err)
	}
	sess, _, _, err := conn.loadSession(hello)
	if err != nil || sess != nil {
		t.Fatalf("expected (nil, nil) for session with empty peerCertificates, got sess=%v err=%v", sess, err)
	}
}

func TestExportKeyingMaterialValidationRound14(t *testing.T) {
	// TLS 1.2 validation before allocation.
	ekm12 := ekmFromMasterSecret(VersionTLS12, cipherSuiteByID(TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256), make([]byte, 48), make([]byte, 32), make([]byte, 32))
	if _, err := ekm12("lbl", nil, -5); err == nil {
		t.Fatalf("expected error for negative TLS 1.2 EKM length")
	}
	if _, err := ekm12("lbl", make([]byte, 1<<16), 32); err == nil {
		t.Fatalf("expected error for oversized TLS 1.2 EKM context")
	}

	// TLS 1.3 bounds validation without panic.
	suite := cipherSuiteTLS13ByID(TLS_AES_128_GCM_SHA256)
	ekm13 := suite.exportKeyingMaterialFromSecret(nil)
	if _, err := ekm13("lbl", nil, -1); err == nil {
		t.Fatalf("expected error for negative TLS 1.3 EKM length")
	}
	if _, err := ekm13("lbl", nil, 255*crypto.SHA256.Size()+1); err == nil {
		t.Fatalf("expected error for oversized TLS 1.3 EKM length")
	}
	if _, err := ekm13(string(make([]byte, 250)), nil, 32); err == nil {
		t.Fatalf("expected error for oversized TLS 1.3 EKM label")
	}
}

func TestExtensionMarshalingBoundsRound14(t *testing.T) {
	pad := &UtlsPaddingExtension{WillPad: true, PaddingLen: -2}
	if pad.Len() >= 0 {
		t.Fatalf("expected negative Len() for negative PaddingLen, got %d", pad.Len())
	}
	if _, err := pad.Read(make([]byte, 16)); err == nil {
		t.Fatalf("expected error from UtlsPaddingExtension.Read with negative PaddingLen")
	}

	sp := &SupportedPointsExtension{SupportedPoints: make([]uint8, 256)}
	if _, err := sp.Read(make([]byte, 300)); err == nil {
		t.Fatalf("expected error for >255 SupportedPoints")
	}

	ri := &RenegotiationInfoExtension{RenegotiatedConnection: make([]byte, 256)}
	if _, err := ri.Read(make([]byte, 300)); err == nil {
		t.Fatalf("expected error for >255 RenegotiatedConnection")
	}

	tb := &FakeTokenBindingExtension{KeyParameters: make([]uint8, 256)}
	if _, err := tb.Read(make([]byte, 300)); err == nil {
		t.Fatalf("expected error for >255 FakeTokenBindingExtension KeyParameters")
	}
}
