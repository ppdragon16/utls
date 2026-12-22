package tls

import (
	"bytes"
	"net"
	"strings"
	"testing"
)

func TestHelloGolangRespectsSetTLSVers(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	cfg := &Config{ServerName: "example.com"}
	uconn := UClient(c1, cfg, HelloGolang)
	if err := uconn.SetTLSVers(VersionTLS12, VersionTLS12, nil); err != nil {
		t.Fatalf("SetTLSVers failed: %v", err)
	}
	if cfg.MinVersion != 0 || cfg.MaxVersion != 0 {
		t.Fatalf("SetTLSVers mutated shared Config: min=%x max=%x", cfg.MinVersion, cfg.MaxVersion)
	}
	hello, _, _, err := uconn.makeClientHello()
	if err != nil {
		t.Fatalf("makeClientHello failed: %v", err)
	}
	if len(hello.supportedVersions) != 1 || hello.supportedVersions[0] != VersionTLS12 {
		t.Fatalf("supportedVersions = %x, want [%x]", hello.supportedVersions, VersionTLS12)
	}
}

func TestApplyPresetMultipleHybridPQKeySharesDistinct(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	uconn := UClient(c1, &Config{ServerName: "example.com"}, HelloCustom)
	ksExt := &KeyShareExtension{
		KeyShares: []KeyShare{
			{Group: X25519MLKEM768},
			{Group: X25519Kyber768Draft00},
		},
	}
	spec := &ClientHelloSpec{
		CipherSuites:       []uint16{TLS_AES_128_GCM_SHA256},
		CompressionMethods: []uint8{compressionNone},
		Extensions: []TLSExtension{
			&SNIExtension{},
			&SupportedVersionsExtension{Versions: []uint16{VersionTLS13}},
			&SupportedCurvesExtension{Curves: []CurveID{X25519MLKEM768, X25519Kyber768Draft00, X25519}},
			ksExt,
		},
	}
	if err := uconn.ApplyPreset(spec); err != nil {
		t.Fatalf("ApplyPreset failed: %v", err)
	}
	if bytes.Equal(ksExt.KeyShares[0].Data, ksExt.KeyShares[1].Data) {
		t.Fatal("two auto-generated hybrid PQ key shares aliased the same buffer")
	}
	if &ksExt.KeyShares[0].Data[0] == &ksExt.KeyShares[1].Data[0] {
		t.Fatal("two auto-generated hybrid PQ key shares share backing array")
	}
	ks := uconn.HandshakeState.State13.KeyShareKeys
	if ks == nil || ks.Mlkem == nil || ks.mlkemGroup != X25519MLKEM768 {
		t.Fatalf("primary hybrid key missing or wrong group: %+v", ks)
	}
	if len(ks.extraMlkem) != 1 || ks.extraMlkem[0].group != X25519Kyber768Draft00 {
		t.Fatalf("secondary hybrid key not preserved: %+v", ks.extraMlkem)
	}
}

func TestALPNAndALPSValidation(t *testing.T) {
	for _, bad := range [][]string{{""}, {strings.Repeat("a", 256)}} {
		ext := &ALPNExtension{AlpnProtocols: bad}
		buf := make([]byte, ext.Len()+16)
		if _, err := ext.Read(buf); err == nil {
			t.Fatalf("ALPNExtension.Read(%q) unexpectedly succeeded", bad)
		}
		alps := &ApplicationSettingsExtension{SupportedProtocols: bad}
		buf = make([]byte, alps.Len()+16)
		if _, err := alps.Read(buf); err == nil {
			t.Fatalf("ApplicationSettingsExtension.Read(%q) unexpectedly succeeded", bad)
		}
	}
}

func TestRemoveSNIExtensionBeforeApplyPresetClearsServerName(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	uconn := UClient(c1, &Config{ServerName: "secret.example.com"}, HelloChrome_120)
	if err := uconn.RemoveSNIExtension(); err != nil {
		t.Fatalf("RemoveSNIExtension failed: %v", err)
	}
	if err := uconn.BuildHandshakeState(); err != nil {
		t.Fatalf("BuildHandshakeState failed: %v", err)
	}
	if uconn.HandshakeState.Hello.ServerName != "" {
		t.Fatalf("Hello.ServerName = %q, want empty after RemoveSNIExtension before ApplyPreset", uconn.HandshakeState.Hello.ServerName)
	}
}

func TestSessionTicketExtensionSupportsTLS10And11(t *testing.T) {
	for _, vers := range []uint16{VersionTLS10, VersionTLS11, VersionTLS12} {
		ext := &SessionTicketExtension{}
		ss := &SessionState{version: vers}
		ext.InitializeByUtls(ss, []byte("ticket"))
		if !ext.IsInitialized() || ext.GetSession() != ss {
			t.Fatalf("InitializeByUtls failed for version %x", vers)
		}
	}
}

func TestRenegotiationVerifyDataRequiresSecureRenegotiation(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	uconn := UClient(c1, &Config{ServerName: "example.com"}, HelloGolang)
	uconn.handshakes = 1
	uconn.secureRenegotiation = false
	uconn.clientFinished = [12]byte{1, 2, 3, 4}

	hello, _, _, err := uconn.makeClientHello()
	if err != nil {
		t.Fatalf("makeClientHello failed: %v", err)
	}
	if len(hello.secureRenegotiation) != 0 {
		t.Fatalf("expected empty secureRenegotiation when peer did not negotiate it, got %x", hello.secureRenegotiation)
	}

	uconn.secureRenegotiation = true
	hello2, _, _, err := uconn.makeClientHello()
	if err != nil {
		t.Fatalf("makeClientHello failed: %v", err)
	}
	if !bytes.Equal(hello2.secureRenegotiation, uconn.clientFinished[:]) {
		t.Fatalf("expected clientFinished in secureRenegotiation, got %x", hello2.secureRenegotiation)
	}
}

func TestTLS13HelloRetryRequestX25519MLKEM768(t *testing.T) {
	c1, c2 := localPipe(t)
	defer c1.Close()
	defer c2.Close()

	serverCfg := testConfig.Clone()
	serverCfg.MinVersion = VersionTLS13
	serverCfg.MaxVersion = VersionTLS13
	serverCfg.CurvePreferences = []CurveID{X25519MLKEM768}
	serverCfg.SessionTicketsDisabled = true

	serverErr := make(chan error, 1)
	go func() {
		defer c2.Close()
		srv := Server(c2, serverCfg)
		serverErr <- srv.Handshake()
	}()

	// Client advertises X25519MLKEM768 in supported_groups but initially only
	// sends an X25519 key_share, forcing the server to emit a HelloRetryRequest
	// requesting X25519MLKEM768.
	clientCfg := &Config{
		InsecureSkipVerify: true,
		MinVersion:         VersionTLS13,
		MaxVersion:         VersionTLS13,
	}
	uconn := UClient(c1, clientCfg, HelloCustom)
	spec := &ClientHelloSpec{
		CipherSuites:       []uint16{TLS_AES_128_GCM_SHA256},
		CompressionMethods: []uint8{compressionNone},
		Extensions: []TLSExtension{
			&SNIExtension{},
			&SupportedVersionsExtension{Versions: []uint16{VersionTLS13}},
			&SupportedCurvesExtension{Curves: []CurveID{X25519MLKEM768, X25519}},
			&SignatureAlgorithmsExtension{SupportedSignatureAlgorithms: []SignatureScheme{
				ECDSAWithP256AndSHA256,
				PSSWithSHA256,
				PKCS1WithSHA256,
			}},
			&KeyShareExtension{KeyShares: []KeyShare{{Group: X25519}}},
		},
	}
	if err := uconn.ApplyPreset(spec); err != nil {
		t.Fatalf("ApplyPreset failed: %v", err)
	}
	if err := uconn.Handshake(); err != nil {
		t.Fatalf("client HRR X25519MLKEM768 handshake failed: %v", err)
	}
	if err := <-serverErr; err != nil {
		t.Fatalf("server HRR X25519MLKEM768 handshake failed: %v", err)
	}
	if !uconn.didHRR {
		t.Fatal("expected HelloRetryRequest to occur")
	}
	if uconn.curveID != X25519MLKEM768 {
		t.Fatalf("negotiated curveID = %v, want X25519MLKEM768", uconn.curveID)
	}
}
