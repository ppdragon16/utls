package tls

import (
	"bytes"
	"net"
	"testing"
	"unsafe"
)

func TestSetSNIPreservesIPLiteralAndEmptySNIExtensionPreservesConfigServerName(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	uconn := UClient(c1, &Config{}, HelloChrome_133)
	uconn.SetSNI("1.1.1.1")
	if err := uconn.BuildHandshakeState(); err != nil {
		t.Fatalf("BuildHandshakeState(IP literal): %v", err)
	}
	if got := uconn.effectiveServerName(); got != "1.1.1.1" {
		t.Fatalf("effectiveServerName() = %q, want %q", got, "1.1.1.1")
	}
	if got := uconn.HandshakeState.Hello.ServerName; got != "" {
		t.Fatalf("wire Hello.ServerName = %q, want empty for IP literal", got)
	}

	c3, c4 := net.Pipe()
	defer c3.Close()
	defer c4.Close()
	custom := UClient(c3, &Config{ServerName: "example.com"}, HelloCustom)
	custom.Extensions = []TLSExtension{&SNIExtension{}}
	if err := custom.ApplyConfig(); err != nil {
		t.Fatalf("ApplyConfig(empty SNIExtension): %v", err)
	}
	if got := custom.effectiveServerName(); got != "example.com" {
		t.Fatalf("effectiveServerName() wiped by empty SNIExtension: got %q, want %q", got, "example.com")
	}
}

func TestSetTLSVersECHRejectsTLS12OnlyPreset(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	uconn := UClient(c1, &Config{
		ServerName:                     "example.com",
		EncryptedClientHelloConfigList: []byte{0x00, 0x01},
	}, HelloCustom)
	if err := uconn.SetTLSVers(VersionTLS12, VersionTLS12, nil); err == nil {
		t.Fatalf("expected error when ECH is configured with TLS 1.2-only version bounds")
	}
}

func TestImportTLSClientHelloBoundsCheck(t *testing.T) {
	// Two key shares each claiming 40000 bytes -> 80008 > 65535 must be rejected.
	ks := []byte{
		0x00, 0x1d, 0x9c, 0x40, // 40000
		0x00, 0x17, 0x9c, 0x40, // 40000
	}
	var spec ClientHelloSpec
	if err := spec.ImportTLSClientHello(map[string][]byte{
		"cipher_suites":       {0x13, 0x01},
		"compression_methods": {0x00},
		"extensions":          {byte(extensionKeyShare >> 8), byte(extensionKeyShare)},
		"key_share":           ks,
	}); err == nil {
		t.Fatalf("expected error for oversized key_share expansion")
	}

	// >255 bytes in uint8-prefixed supported_versions must be rejected.
	bigSV := make([]byte, 256)
	if err := spec.ImportTLSClientHello(map[string][]byte{
		"cipher_suites":       {0x13, 0x01},
		"compression_methods": {0x00},
		"extensions":          {byte(extensionSupportedVersions >> 8), byte(extensionSupportedVersions)},
		"supported_versions":  bigSV,
	}); err == nil {
		t.Fatalf("expected error for >255B supported_versions")
	}
}

func TestUConnUnsolicitedALPSRejected(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	uconn := UClient(c1, &Config{ServerName: "example.com"}, HelloFirefox_120)
	if err := uconn.BuildHandshakeState(); err != nil {
		t.Fatalf("BuildHandshakeState: %v", err)
	}
	uconn.vers = VersionTLS13
	uconn.clientProtocol = "h2"

	hs := &clientHandshakeStateTLS13{c: uconn.Conn, uconn: uconn}
	ee := &encryptedExtensionsMsg{}
	ee.utls.applicationSettingsCodepoint = utlsExtensionApplicationSettings

	// Firefox does not offer ALPS, so unsolicited ALPS must be rejected.
	if err := hs.utlsReadServerParameters(ee); err == nil {
		t.Fatalf("expected error for unsolicited ALPS on Firefox preset")
	}

	// Offering old ALPS (17513) must reject new ALPS (17613) and accept 17513.
	uconn.utls.offeredALPSMask = 1
	ee.utls.applicationSettingsCodepoint = utlsExtensionApplicationSettingsNew
	if err := hs.utlsReadServerParameters(ee); err == nil {
		t.Fatalf("expected error for mismatched ALPS codepoint 17613 when only 17513 was offered")
	}
	ee.utls.applicationSettingsCodepoint = utlsExtensionApplicationSettings
	if err := hs.utlsReadServerParameters(ee); err != nil {
		t.Fatalf("unexpected error for matching offered ALPS 17513: %v", err)
	}

	// When ECH was accepted, inner ClientHello does not carry ALPS, so ALPS must be rejected.
	uconn.echAccepted = true
	if err := hs.utlsReadServerParameters(ee); err == nil {
		t.Fatalf("expected error for ALPS when ECH was accepted")
	}
}

func TestUQUICConnNoPSKSkipsSpuriousResumeSession(t *testing.T) {
	cache := NewLRUClientSessionCache(4)
	cache.Put("quic-resume.example.com", &ClientSessionState{
		session: &SessionState{
			version:     VersionTLS13,
			cipherSuite: TLS_AES_128_GCM_SHA256,
			ticket:      []byte("ticket"),
			EarlyData:   true,
		},
	})
	qconn := UQUICClient(&QUICConfig{
		TLSConfig: &Config{
			ServerName:         "quic-resume.example.com",
			ClientSessionCache: cache,
			NextProtos:         []string{"h3"},
		},
		EnableSessionEvents: true,
	}, HelloChrome_133)

	if err := qconn.conn.BuildHandshakeState(); err != nil {
		t.Fatalf("BuildHandshakeState: %v", err)
	}
	for _, ev := range qconn.conn.quic.events {
		if ev.Kind == QUICResumeSession {
			t.Fatalf("unexpected QUICResumeSession event for preset without PSK extension")
		}
	}
}

func TestConnFlushAndCloseRecyclesSendBufSafely(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c2.Close()

	conn := Client(c1, &Config{ServerName: "example.com"})
	conn.setBuffering(true)
	conn.out.Lock()
	_, err := conn.write([]byte("buffered-alert"))
	conn.out.Unlock()
	if err != nil {
		t.Fatalf("buffered write: %v", err)
	}
	if conn.sendBuf == nil {
		t.Fatalf("expected sendBuf to be allocated while buffering")
	}
	if err := conn.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if conn.sendBuf != nil || conn.buffering {
		t.Fatalf("Close did not recycle sendBuf / clear buffering: sendBuf=%v buffering=%v", conn.sendBuf != nil, conn.buffering)
	}
}

func TestSendSessionTicketReturnsOriginalPooledBufAndClearsSecretOnGrow(t *testing.T) {
	origGet, origPut := GetBuffer, PutBuffer
	defer func() {
		GetBuffer = origGet
		PutBuffer = origPut
	}()

	var gotPtrs []*byte
	var putBufs [][]byte
	GetBuffer = func(size int) []byte {
		b := make([]byte, size)
		gotPtrs = append(gotPtrs, unsafe.SliceData(b))
		return b
	}
	PutBuffer = func(b []byte) {
		putBufs = append(putBufs, b)
	}

	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()
	go func() {
		buf := make([]byte, 4096)
		for {
			if _, err := c2.Read(buf); err != nil {
				return
			}
		}
	}()

	cfg := &Config{
		SessionTicketKey: [32]byte{1, 2, 3, 4},
	}
	conn := Server(c1, cfg)
	conn.vers = VersionTLS13
	conn.cipherSuite = TLS_AES_128_GCM_SHA256
	conn.resumptionSecret = bytes.Repeat([]byte{0x5A}, 32)
	conn.ticketKeys = []ticketKey{cfg.ticketKeyFromBytes(cfg.SessionTicketKey)}
	conn.isHandshakeComplete.Store(true)

	// Force SessionState.appendBytes to exceed the initial 256B pooled buffer.
	extra := [][]byte{bytes.Repeat([]byte{0xEE}, 512)}
	if err := conn.sendSessionTicket(false, extra); err != nil {
		t.Fatalf("sendSessionTicket: %v", err)
	}

	// Verify the original 256B stateBuf was returned (not a grown slice) and cleared.
	foundOriginal256 := false
	for _, b := range putBufs {
		if cap(b) == 256 {
			ptr := unsafe.SliceData(b)
			for _, gp := range gotPtrs {
				if gp == ptr {
					foundOriginal256 = true
					full := b[:cap(b)]
					for i, v := range full {
						if v != 0 {
							t.Fatalf("returned 256B stateBuf[%d] = 0x%02x, want cleared 0x00", i, v)
						}
					}
				}
			}
		} else if cap(b) > 256 {
			// Ensure no non-pooled grown cryptobyte slice was passed to PutBuffer.
			ptr := unsafe.SliceData(b)
			matched := false
			for _, gp := range gotPtrs {
				if gp == ptr {
					matched = true
					break
				}
			}
			if !matched {
				t.Fatalf("PutBuffer received non-pooled grown slice (cap=%d)", cap(b))
			}
		}
	}
	if !foundOriginal256 {
		t.Fatalf("original 256B stateBuf was leaked (never returned to PutBuffer)")
	}
}
