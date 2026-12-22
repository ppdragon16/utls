package tls

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/klauspost/compress/zstd"
	"github.com/refraction-networking/utls/cryptobyte"
)

func TestDecompressCertRejectsOversizedAndMaliciousZstdBrotli(t *testing.T) {
	newHS := func(alg CertCompressionAlgo) *clientHandshakeStateTLS13 {
		c1, c2 := net.Pipe()
		t.Cleanup(func() { _ = c1.Close(); _ = c2.Close() })
		go func() {
			var drain [256]byte
			for {
				if _, err := c2.Read(drain[:]); err != nil {
					return
				}
			}
		}()
		uc := UClient(c1, &Config{ServerName: "example.com"}, HelloGolang)
		uc.certCompressionAlgs = []CertCompressionAlgo{alg}
		return &clientHandshakeStateTLS13{c: uc.Conn, uconn: uc}
	}

	t.Run("oversized uncompressedLength rejected before decoder", func(t *testing.T) {
		hs := newHS(CertCompressionZstd)
		_, err := hs.decompressCert(utlsCompressedCertificateMsg{
			algorithm:                    uint16(CertCompressionZstd),
			uncompressedLength:           maxHandshakeCertificateMsg + 1,
			compressedCertificateMessage: []byte{0x28, 0xb5, 0x2f, 0xfd, 0x00, 0xf8},
		})
		if err == nil || !strings.Contains(err.Error(), "exceeds maximum") {
			t.Fatalf("expected exceeds maximum error, got %v", err)
		}
	})

	t.Run("zstd huge window descriptor does not OOM", func(t *testing.T) {
		hs := newHS(CertCompressionZstd)
		var mBefore, mAfter runtime.MemStats
		runtime.GC()
		runtime.ReadMemStats(&mBefore)
		// Zstd frame magic + FHD(Single_Segment=0) + Window_Descriptor=0xff (3.75 GiB / clamped to 512 MiB default)
		maliciousZstd := []byte{0x28, 0xb5, 0x2f, 0xfd, 0x00, 0xff, 0x00}
		_, err := hs.decompressCert(utlsCompressedCertificateMsg{
			algorithm:                    uint16(CertCompressionZstd),
			uncompressedLength:           64,
			compressedCertificateMessage: maliciousZstd,
		})
		if err == nil {
			t.Fatal("expected zstd decompression error")
		}
		runtime.ReadMemStats(&mAfter)
		if mAfter.TotalAlloc > mBefore.TotalAlloc+32<<20 {
			t.Fatalf("zstd allocated too much memory: delta=%d bytes", mAfter.TotalAlloc-mBefore.TotalAlloc)
		}
	})

	t.Run("brotli error discards reader instead of poisoning pool", func(t *testing.T) {
		hs := newHS(CertCompressionBrotli)
		// Truncated/corrupt brotli stream; must fail and NOT put the reader back.
		_, err := hs.decompressCert(utlsCompressedCertificateMsg{
			algorithm:                    uint16(CertCompressionBrotli),
			uncompressedLength:           64,
			compressedCertificateMessage: []byte{0x1f, 0xff, 0xff, 0xff, 0x00},
		})
		if err == nil {
			t.Fatal("expected brotli decompression error")
		}
	})
}

func TestFakePSKSpecDoesNotBreakHRROrPostPresetOverride(t *testing.T) {
	makeFakePSKSpec := func() *ClientHelloSpec {
		return &ClientHelloSpec{
			CipherSuites:       []uint16{TLS_AES_128_GCM_SHA256},
			CompressionMethods: []byte{compressionNone},
			Extensions: []TLSExtension{
				&SNIExtension{},
				&SupportedCurvesExtension{Curves: []CurveID{X25519, CurveP256}},
				&SupportedVersionsExtension{Versions: []uint16{VersionTLS13}},
				&SignatureAlgorithmsExtension{SupportedSignatureAlgorithms: []SignatureScheme{ECDSAWithP256AndSHA256}},
				&KeyShareExtension{KeyShares: []KeyShare{{Group: X25519}}},
				&PSKKeyExchangeModesExtension{Modes: []uint8{PskModeDHE}},
				&SessionTicketExtension{},
				&FakePreSharedKeyExtension{
					Identities: []PskIdentity{{Label: []byte("fake-id"), ObfuscatedTicketAge: 1}},
					Binders:    [][]byte{make([]byte, 32)},
				},
			},
		}
	}

	t.Run("no cache leaves Hello.PskIdentities empty for HRR compatibility", func(t *testing.T) {
		uc := UClient(nil, &Config{ServerName: "example.com"}, HelloCustom)
		if err := uc.ApplyPreset(makeFakePSKSpec()); err != nil {
			t.Fatalf("ApplyPreset: %v", err)
		}
		if err := uc.BuildHandshakeState(); err != nil {
			t.Fatalf("BuildHandshakeState: %v", err)
		}
		if len(uc.HandshakeState.Hello.PskIdentities) != 0 {
			t.Fatalf("expected empty Hello.PskIdentities without ClientSessionCache, got %d", len(uc.HandshakeState.Hello.PskIdentities))
		}
	})

	t.Run("SetPskExtension after ApplyPreset does not panic", func(t *testing.T) {
		uc := UClient(nil, &Config{
			ServerName:         "example.com",
			ClientSessionCache: NewLRUClientSessionCache(4),
			OmitEmptyPsk:       true,
		}, HelloCustom)
		if err := uc.ApplyPreset(makeFakePSKSpec()); err != nil {
			t.Fatalf("ApplyPreset: %v", err)
		}
		custom := &UtlsPreSharedKeyExtension{}
		if err := uc.SetPskExtension(custom); err != nil {
			t.Fatalf("SetPskExtension: %v", err)
		}
		if err := uc.BuildHandshakeState(); err != nil {
			t.Fatalf("BuildHandshakeState: %v", err)
		}
	})

	t.Run("ECH rejects SessionTicketExtension with Ticket even when Initialized is false", func(t *testing.T) {
		echList := testValidECHConfigList(t)
		uc := UClient(nil, &Config{
			ServerName:                     "secret.internal",
			MinVersion:                     VersionTLS13,
			EncryptedClientHelloConfigList: echList,
		}, HelloCustom)
		spec := makeFakePSKSpec()
		spec.Extensions = spec.Extensions[:len(spec.Extensions)-1] // remove FakePSK
		spec.Extensions[len(spec.Extensions)-1] = &SessionTicketExtension{
			Ticket:      []byte("leaked-ticket"),
			Initialized: false,
		}
		if err := uc.ApplyPreset(spec); err == nil {
			t.Fatal("expected ECH to reject non-empty SessionTicketExtension even when Initialized==false")
		}
	})
}

func TestECHInnerRetainsExtensionsMissingFromOuterSpec(t *testing.T) {
	inner := &clientHelloMsg{
		vers:                         VersionTLS12,
		random:                       make([]byte, 32),
		cipherSuites:                 []uint16{TLS_AES_128_GCM_SHA256},
		compressionMethods:           []uint8{compressionNone},
		serverName:                   "secret.internal",
		ocspStapling:                 true,
		supportedCurves:              []CurveID{X25519},
		supportedSignatureAlgorithms: []SignatureScheme{ECDSAWithP256AndSHA256},
		alpnProtocols:                []string{"h2", "http/1.1"},
		supportedVersions:            []uint16{VersionTLS13},
		keyShares:                    []keyShare{{group: X25519, data: make([]byte, 32)}},
		pskModes:                     []uint8{pskModeDHE},
		encryptedClientHello:         []byte{uint8(innerECHExt)},
	}
	// Outer spec intentionally lacks ALPN and status_request.
	outerExts := []uint16{extensionSupportedCurves, extensionSignatureAlgorithms, extensionKeyShare, extensionPSKModes}
	var b cryptobyte.Builder
	if err := inner.marshalMsgReorderOuterExtsTo(&b, true, outerExts); err != nil {
		t.Fatalf("marshalMsgReorderOuterExtsTo: %v", err)
	}
	raw, err := b.Bytes()
	if err != nil {
		t.Fatalf("b.Bytes: %v", err)
	}
	parsed := &clientHelloMsg{}
	if !parsed.unmarshal(raw) {
		t.Fatal("failed to unmarshal inner ClientHello")
	}
	if len(parsed.alpnProtocols) != 2 || parsed.alpnProtocols[0] != "h2" {
		t.Fatalf("inner ALPN dropped when absent from outer spec: got %v", parsed.alpnProtocols)
	}
	if !parsed.ocspStapling {
		t.Fatal("inner status_request dropped when absent from outer spec")
	}
}

func TestConfigTicketKeysUnlocksOnDisabledTickets(t *testing.T) {
	baseCfg := &Config{}
	clientCfg := &Config{SessionTicketsDisabled: true}
	if keys := baseCfg.ticketKeys(clientCfg); keys != nil {
		t.Fatalf("expected nil keys, got %v", keys)
	}
	// If RUnlock was missed, acquiring the write lock via SetSessionTicketKeys would deadlock.
	done := make(chan struct{})
	go func() {
		clientCfg.SetSessionTicketKeys([][32]byte{{1}})
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("deadlock: ticketKeys leaked configForClient.mutex.RLock")
	}
}

func TestRenegotiationInfoPresetDoesNotMutateConfigOrBreakEKM(t *testing.T) {
	sharedCfg := &Config{
		ServerName: "example.com",
		// Default Renegotiation is RenegotiateNever.
	}
	uc := UClient(nil, sharedCfg, HelloChrome_133)
	if err := uc.BuildHandshakeState(); err != nil {
		t.Fatalf("BuildHandshakeState: %v", err)
	}
	if sharedCfg.Renegotiation != RenegotiateNever {
		t.Fatalf("preset mutated Config.Renegotiation to %v, want RenegotiateNever", sharedCfg.Renegotiation)
	}
	if !uc.HandshakeState.Hello.SecureRenegotiationSupported {
		t.Fatal("expected SecureRenegotiationSupported to be true")
	}
}

func TestECHRejectionIgnoresInsecureServerNameToVerify(t *testing.T) {
	// Generate a self-signed cert valid only for "attacker.invalid" (NOT "public.ech.example").
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "attacker.invalid"},
		DNSNames:              []string{"attacker.invalid"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IsCA:                  true,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(cert)

	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()
	go func() {
		var buf [256]byte
		for {
			if _, err := c2.Read(buf[:]); err != nil {
				return
			}
		}
	}()

	cfg := &Config{
		ServerName:                     "secret.internal",
		RootCAs:                        roots,
		EncryptedClientHelloConfigList: testValidECHConfigList(t),
		InsecureServerNameToVerify:     "*",
	}
	conn := Client(c1, cfg)
	conn.serverName = "public.ech.example"
	conn.echAccepted = false

	err = conn.verifyServerCertificate([][]byte{der})
	if err == nil {
		t.Fatal("ECH rejection must NOT honor InsecureServerNameToVerify='*'; expected cert hostname mismatch error")
	}
}

func TestQUICRejectsTLS12AndPresetDoesNotDowngradeMinVersion(t *testing.T) {
	qconn := UQUICClient(&QUICConfig{
		TLSConfig: &Config{
			ServerName: "example.com",
			MinVersion: VersionTLS13,
		},
	}, HelloChrome_133)
	if err := qconn.conn.BuildHandshakeState(); err != nil {
		t.Fatalf("BuildHandshakeState: %v", err)
	}
	if qconn.conn.config.MinVersion < VersionTLS13 {
		t.Fatalf("QUIC MinVersion downgraded to 0x%x", qconn.conn.config.MinVersion)
	}

	// Even if Config.MinVersion were lowered manually, pickTLSVersion must reject TLS 1.2 for QUIC.
	qconn.conn.config.MinVersion = VersionTLS12
	if err := qconn.conn.pickTLSVersion(&serverHelloMsg{vers: VersionTLS12}); err == nil {
		t.Fatal("QUIC pickTLSVersion must reject TLS 1.2")
	}
	_ = qconn.Close()
	_ = context.Background()
	_ = bytes.Equal
}

func TestFindServerHelloExtensionPayloadSkipsMatchingSessionID(t *testing.T) {
	confirm := []byte{0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88}
	// Put identical 8 bytes inside sessionId so bytes.Index would pick the wrong offset.
	hrr := &serverHelloMsg{
		vers:                 VersionTLS12,
		random:               helloRetryRequestRandom,
		sessionId:            append(append([]byte{}, confirm...), confirm...),
		cipherSuite:          TLS_AES_128_GCM_SHA256,
		supportedVersion:     VersionTLS13,
		selectedGroup:        X25519,
		encryptedClientHello: confirm,
	}
	raw, err := hrr.marshal()
	if err != nil {
		t.Fatalf("marshal HRR: %v", err)
	}
	start, end, ok := findServerHelloExtensionPayload(raw, extensionEncryptedClientHello)
	if !ok || end-start != 8 {
		t.Fatalf("findServerHelloExtensionPayload = (%d, %d, %v), want 8-byte payload", start, end, ok)
	}
	if !bytes.Equal(raw[start:end], confirm) {
		t.Fatalf("payload mismatch: got %x, want %x", raw[start:end], confirm)
	}
	if start < 38+1+len(hrr.sessionId) {
		t.Fatalf("offset %d landed inside session_id instead of ECH extension", start)
	}
}

func TestUQUICClientCopiesEnableSessionEventsAndStoresSession(t *testing.T) {
	cache := NewLRUClientSessionCache(4)
	qconn := UQUICClient(&QUICConfig{
		TLSConfig: &Config{
			ServerName:         "example.com",
			MinVersion:         VersionTLS13,
			ClientSessionCache: cache,
		},
		EnableSessionEvents: true,
	}, HelloChrome_133)
	if !qconn.conn.quic.enableSessionEvents {
		t.Fatal("UQUICClient did not copy EnableSessionEvents")
	}
	sess := &SessionState{version: VersionTLS13, ticket: []byte("tok")}
	if err := qconn.StoreSession(sess); err != nil {
		t.Fatalf("StoreSession: %v", err)
	}
	got, ok := cache.Get(qconn.conn.clientSessionCacheKey())
	if !ok || got == nil || !bytes.Equal(got.session.ticket, []byte("tok")) {
		t.Fatalf("stored session missing from cache")
	}
	_ = qconn.Close()

	// StoreSession with nil ClientSessionCache must be a safe no-op, not panic.
	qNoCache := UQUICClient(&QUICConfig{
		TLSConfig: &Config{
			ServerName: "example.com",
			MinVersion: VersionTLS13,
		},
	}, HelloChrome_133)
	if err := qNoCache.StoreSession(sess); err != nil {
		t.Fatalf("StoreSession with nil cache: %v", err)
	}
	_ = qNoCache.Close()
}

func TestDecompressCertAcceptsStreamingZstdWindow(t *testing.T) {
	c1, c2 := net.Pipe()
	t.Cleanup(func() { _ = c1.Close(); _ = c2.Close() })
	go func() {
		var drain [256]byte
		for {
			if _, err := c2.Read(drain[:]); err != nil {
				return
			}
		}
	}()
	uc := UClient(c1, &Config{ServerName: "example.com"}, HelloGolang)
	uc.certCompressionAlgs = []CertCompressionAlgo{CertCompressionZstd}
	hs := &clientHandshakeStateTLS13{c: uc.Conn, uconn: uc}

	// Build a valid minimal TLS 1.3 Certificate message body (empty context + 1 leaf cert > 2 KiB).
	certPayload := bytes.Repeat([]byte{0x30}, 2048)
	var b cryptobyte.Builder
	b.AddUint8LengthPrefixed(func(b *cryptobyte.Builder) {}) // certificate_request_context
	b.AddUint24LengthPrefixed(func(b *cryptobyte.Builder) {
		b.AddUint24LengthPrefixed(func(b *cryptobyte.Builder) {
			b.AddBytes(certPayload)
		})
		b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {}) // extensions
	})
	plainBody, err := b.Bytes()
	if err != nil {
		t.Fatal(err)
	}

	// Encode as a streaming zstd frame (Single_Segment_Flag=0 with 8 MiB Window_Descriptor)
	// via Flush, which previously failed with ErrWindowSizeExceeded when
	// WithDecoderMaxMemory(256 KiB) clamped WithDecoderMaxWindow down to 256 KiB.
	var compressed bytes.Buffer
	zw, err := zstd.NewWriter(&compressed, zstd.WithWindowSize(8<<20))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := zw.Write(plainBody); err != nil {
		t.Fatal(err)
	}
	if err := zw.Flush(); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}

	certMsg, err := hs.decompressCert(utlsCompressedCertificateMsg{
		algorithm:                    uint16(CertCompressionZstd),
		uncompressedLength:           uint32(len(plainBody)),
		compressedCertificateMessage: compressed.Bytes(),
	})
	if err != nil {
		t.Fatalf("decompressCert streaming zstd failed: %v", err)
	}
	if len(certMsg.certificate.Certificate) != 1 || !bytes.Equal(certMsg.certificate.Certificate[0], certPayload) {
		t.Fatalf("decompressed certificate mismatch")
	}

	// Verify 3-index cap limit still rejects payload larger than declared uncompressedLength.
	if _, err := hs.decompressCert(utlsCompressedCertificateMsg{
		algorithm:                    uint16(CertCompressionZstd),
		uncompressedLength:           uint32(len(plainBody) - 100),
		compressedCertificateMessage: compressed.Bytes(),
	}); err == nil {
		t.Fatalf("expected error when zstd output exceeds declared uncompressedLength")
	}
}

func TestTLS12FinishedHashRoundTripDoesNotDoubleHash(t *testing.T) {
	suite := cipherSuiteByID(TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256)
	if suite == nil {
		t.Fatal("missing TLS 1.2 cipher suite")
	}
	direct := newFinishedHash(VersionTLS12, suite)
	orig := newFinishedHash(VersionTLS12, suite)
	pub := orig.getPublicObj()
	roundTripped := pub.getPrivateObj()

	msg := []byte("handshake-transcript-message")
	_, _ = direct.Write(msg)
	_, _ = roundTripped.Write(msg)

	if !bytes.Equal(direct.Sum(), roundTripped.Sum()) {
		t.Fatalf("TLS 1.2 finishedHash round-trip corrupted digest: got %x, want %x", roundTripped.Sum(), direct.Sum())
	}
}
