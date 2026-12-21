package tls

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"io"
	"math/big"
	"net"
	"strings"
	"testing"
	"time"
)

func testValidECHConfigList(t *testing.T) []byte {
	t.Helper()
	// Valid RFC 9849 ECHConfigList with public_name = "cloudflare-ech.com".
	b, err := hex.DecodeString("0045fe0d0041590020002092a01233db2218518ccbbbbc24df20686af417b37388de6460e94011974777090004000100010012636c6f7564666c6172652d6563682e636f6d0000")
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestECHSetSNIDoesNotLeakInnerSNIInOuterHello(t *testing.T) {
	echList := testValidECHConfigList(t)

	t.Run("SetSNI after ApplyPreset", func(t *testing.T) {
		cfg := &Config{
			ServerName:                     "initial.example",
			EncryptedClientHelloConfigList: echList,
		}
		uconn := UClient(nil, cfg, HelloCustom)
		spec, err := UTLSIdToSpec(HelloChrome_133)
		if err != nil {
			t.Fatal(err)
		}
		if err := uconn.ApplyPreset(&spec); err != nil {
			t.Fatal(err)
		}
		uconn.SetSNI("secret.internal")
		if err := uconn.BuildHandshakeState(); err != nil {
			t.Fatal(err)
		}
		raw := uconn.HandshakeState.Hello.Raw
		if bytes.Contains(raw, []byte("secret.internal")) {
			t.Fatalf("outer ClientHello leaked private SNI in plaintext")
		}
		if !bytes.Contains(raw, []byte("cloudflare-ech.com")) {
			t.Fatalf("outer ClientHello missing ECH PublicName")
		}
		if uconn.HandshakeState.Hello.ServerName != "cloudflare-ech.com" {
			t.Fatalf("outer Hello.ServerName = %q, want cloudflare-ech.com", uconn.HandshakeState.Hello.ServerName)
		}
		if uconn.echCtx == nil || uconn.echCtx.innerHello == nil || uconn.echCtx.innerHello.serverName != "secret.internal" {
			t.Fatalf("innerHello.serverName = %v, want secret.internal", uconn.echCtx)
		}
	})

	t.Run("ECH enabled after BuildHandshakeStateWithoutSession", func(t *testing.T) {
		cfg := &Config{
			ServerName: "secret.internal",
			MinVersion: VersionTLS13,
		}
		uconn := UClient(nil, cfg, HelloChrome_133)
		if err := uconn.BuildHandshakeStateWithoutSession(); err != nil {
			t.Fatal(err)
		}
		cfg.EncryptedClientHelloConfigList = echList
		cfg.MinVersion = VersionTLS13
		if err := uconn.BuildHandshakeState(); err != nil {
			t.Fatal(err)
		}
		raw := uconn.HandshakeState.Hello.Raw
		if bytes.Contains(raw, []byte("secret.internal")) {
			t.Fatalf("outer ClientHello leaked private SNI in plaintext after late ECH config")
		}
		if !bytes.Contains(raw, []byte("cloudflare-ech.com")) {
			t.Fatalf("outer ClientHello missing ECH PublicName after late ECH config")
		}
	})
}

func TestECHInnerClientHelloPaddingHidesSNILength(t *testing.T) {
	makeInner := func(sni string) *clientHelloMsg {
		return &clientHelloMsg{
			vers:                 VersionTLS12,
			random:               make([]byte, 32),
			cipherSuites:         []uint16{TLS_AES_128_GCM_SHA256},
			compressionMethods:   []uint8{compressionNone},
			serverName:           sni,
			supportedVersions:    []uint16{VersionTLS13},
			encryptedClientHello: []byte{uint8(innerECHExt)},
		}
	}

	encShort, err := encodeInnerClientHello(makeInner("a.example"), 64)
	if err != nil {
		t.Fatal(err)
	}
	encLong, err := encodeInnerClientHello(makeInner("much-longer-host.example"), 64)
	if err != nil {
		t.Fatal(err)
	}
	if len(encShort)%32 != 0 {
		t.Fatalf("encoded inner length %d is not a multiple of 32", len(encShort))
	}
	if len(encShort) != len(encLong) {
		t.Fatalf("inner padding failed to hide SNI length: len(short)=%d != len(long)=%d", len(encShort), len(encLong))
	}
}

func TestSpecPreInitializedSessionExtsHandledSafely(t *testing.T) {
	echList := testValidECHConfigList(t)

	t.Run("spec FakePSK rejected when ECH enabled", func(t *testing.T) {
		uconn := UClient(nil, &Config{
			ServerName:                     "secret.example",
			EncryptedClientHelloConfigList: echList,
		}, HelloCustom)
		spec, err := UTLSIdToSpec(HelloChrome_133)
		if err != nil {
			t.Fatal(err)
		}
		spec.Extensions = append(spec.Extensions, &FakePreSharedKeyExtension{
			Identities: []PskIdentity{{Label: []byte("fake-id"), ObfuscatedTicketAge: 1}},
			Binders:    [][]byte{make([]byte, 32)},
		})
		if err := uconn.ApplyPreset(&spec); err == nil || !strings.Contains(err.Error(), "ECH") {
			t.Fatalf("ApplyPreset with ECH + pre-initialized FakePSK = %v, want ECH error", err)
		}
	})

	t.Run("spec FakePSK with ClientSessionCache does not panic", func(t *testing.T) {
		cache := NewLRUClientSessionCache(4)
		cache.Put("example.com", &ClientSessionState{
			session: &SessionState{
				version:     VersionTLS13,
				cipherSuite: TLS_AES_128_GCM_SHA256,
				ticket:      []byte("cached-ticket"),
				secret:      make([]byte, 32),
				useBy:       uint64(time.Now().Add(time.Hour).Unix()),
			},
		})
		uconn := UClient(nil, &Config{
			ServerName:         "example.com",
			ClientSessionCache: cache,
		}, HelloCustom)
		spec, err := UTLSIdToSpec(HelloChrome_133)
		if err != nil {
			t.Fatal(err)
		}
		spec.Extensions = append(spec.Extensions, &FakePreSharedKeyExtension{
			Identities: []PskIdentity{{Label: []byte("fake-id"), ObfuscatedTicketAge: 1}},
			Binders:    [][]byte{make([]byte, 32)},
		})
		if err := uconn.ApplyPreset(&spec); err != nil {
			t.Fatalf("ApplyPreset: %v", err)
		}
		if err := uconn.BuildHandshakeState(); err != nil {
			t.Fatalf("BuildHandshakeState: %v", err)
		}
	})
}

func testSelfSignedCert(t *testing.T) Certificate {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "localhost"},
		DNSNames:     []string{"localhost"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	return Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  priv,
	}
}

func TestUConnHelloGolangTLS12RenegotiationDoesNotPanic(t *testing.T) {
	cert := testSelfSignedCert(t)
	for _, tc := range []struct {
		name string
		id   ClientHelloID
	}{
		{"HelloGolang", HelloGolang},
		{"HelloChrome_133", HelloChrome_133},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c1, c2 := net.Pipe()
			defer c1.Close()
			defer c2.Close()

			renegHelloCh := make(chan *clientHelloMsg, 1)
			srvErr := make(chan error, 1)
			go func() {
				srv := Server(c2, &Config{
					Certificates: []Certificate{cert},
					MinVersion:   VersionTLS12,
					MaxVersion:   VersionTLS12,
				})
				if err := srv.Handshake(); err != nil {
					srvErr <- err
					return
				}
				// Trigger TLS 1.2 renegotiation by writing HelloRequest, then read
				// the client's renegotiated ClientHello directly (Go's Server does
				// not implement server-side renegotiation).
				srv.handshakeMutex.Lock()
				if _, err := srv.writeHandshakeRecord(&helloRequestMsg{}, nil); err != nil {
					srv.handshakeMutex.Unlock()
					srvErr <- err
					return
				}
				srv.handshakeMutex.Unlock()
				msg, err := srv.readHandshake(nil)
				if err != nil {
					srvErr <- err
					return
				}
				ch, ok := msg.(*clientHelloMsg)
				if !ok {
					srvErr <- io.ErrUnexpectedEOF
					return
				}
				renegHelloCh <- ch
				_ = srv.Close()
				srvErr <- nil
			}()

			uconn := UClient(c1, &Config{
				ServerName:         "localhost",
				InsecureSkipVerify: true,
				MinVersion:         VersionTLS12,
				MaxVersion:         VersionTLS12,
				Renegotiation:      RenegotiateOnceAsClient,
			}, tc.id)
			if err := uconn.Handshake(); err != nil {
				t.Fatalf("initial handshake: %v", err)
			}
			firstRandom := append([]byte(nil), uconn.HandshakeState.Hello.Random...)
			firstClientFinished := append([]byte(nil), uconn.clientFinished[:]...)

			// Read triggers handleRenegotiation; must not panic.
			_, _ = uconn.Read(make([]byte, 16))
			if err := <-srvErr; err != nil {
				t.Fatalf("server err: %v", err)
			}
			renegCH := <-renegHelloCh
			if bytes.Equal(renegCH.random, firstRandom) {
				t.Fatalf("renegotiated ClientHello reused initial Random")
			}
			if !bytes.Equal(renegCH.secureRenegotiation, firstClientFinished) {
				t.Fatalf("renegotiated ClientHello renegotiation_info = %x, want %x", renegCH.secureRenegotiation, firstClientFinished)
			}
		})
	}
}

func TestQUICECHDoesNotSetEarlyDataOnInnerHello(t *testing.T) {
	cache := NewLRUClientSessionCache(4)
	cache.Put("example.com", &ClientSessionState{
		session: &SessionState{
			version:      VersionTLS13,
			cipherSuite:  TLS_AES_128_GCM_SHA256,
			alpnProtocol: "h3",
			EarlyData:    true,
			ticket:       []byte("ticket"),
			secret:       make([]byte, 32),
			useBy:        uint64(time.Now().Add(time.Hour).Unix()),
		},
	})
	cfg := &Config{
		ServerName:                     "example.com",
		InsecureSkipVerify:             true,
		InsecureSkipTimeVerify:         true,
		ClientSessionCache:             cache,
		NextProtos:                     []string{"h3"},
		EncryptedClientHelloConfigList: testValidECHConfigList(t),
	}
	c := &Conn{
		config:   cfg,
		isClient: true,
		quic:     &quicState{},
	}
	hello := &clientHelloMsg{
		vers:                 VersionTLS12,
		random:               make([]byte, 32),
		cipherSuites:         []uint16{TLS_AES_128_GCM_SHA256},
		compressionMethods:   []uint8{compressionNone},
		serverName:           "example.com",
		alpnProtocols:        []string{"h3"},
		supportedVersions:    []uint16{VersionTLS13},
		encryptedClientHello: []byte{uint8(innerECHExt)},
	}
	sess, _, _, err := c.loadSession(hello)
	if err != nil {
		t.Fatalf("loadSession: %v", err)
	}
	if sess == nil {
		t.Fatalf("expected resumed session for ECH inner hello")
	}
	if hello.earlyData {
		t.Fatalf("expected hello.earlyData == false for QUIC + ECH inner hello")
	}
}
