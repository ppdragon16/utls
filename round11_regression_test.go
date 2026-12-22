package tls

import (
	"context"
	"net"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/cryptobyte"
)

func TestSharedConfigNotMutatedAcrossPresetsAndConcurrentBuilds(t *testing.T) {
	sharedCfg := &Config{
		ServerName:       "example.com",
		NextProtos:       []string{"http/1.1"},
		CurvePreferences: []CurveID{CurveP256},
		MinVersion:       VersionTLS12,
		MaxVersion:       0,
	}

	// Build a TLS 1.2-only preset first, then a TLS 1.3 preset sharing the same *Config.
	c1, s1 := net.Pipe()
	defer c1.Close()
	defer s1.Close()
	uc1 := UClient(c1, sharedCfg, HelloChrome_62)
	if err := uc1.BuildHandshakeState(); err != nil {
		t.Fatalf("HelloChrome_62 BuildHandshakeState: %v", err)
	}
	if sharedCfg.MaxVersion != 0 || sharedCfg.MinVersion != VersionTLS12 {
		t.Fatalf("sharedCfg versions mutated: min=0x%x max=0x%x", sharedCfg.MinVersion, sharedCfg.MaxVersion)
	}
	if len(sharedCfg.NextProtos) != 1 || sharedCfg.NextProtos[0] != "http/1.1" {
		t.Fatalf("sharedCfg.NextProtos mutated: %v", sharedCfg.NextProtos)
	}
	if len(sharedCfg.CurvePreferences) != 1 || sharedCfg.CurvePreferences[0] != CurveP256 {
		t.Fatalf("sharedCfg.CurvePreferences mutated: %v", sharedCfg.CurvePreferences)
	}

	// Subsequent TLS 1.3 preset must still accept TLS 1.3 in pickTLSVersion.
	c2, s2 := net.Pipe()
	defer c2.Close()
	defer s2.Close()
	uc2 := UClient(c2, sharedCfg, HelloChrome_133)
	if err := uc2.BuildHandshakeState(); err != nil {
		t.Fatalf("HelloChrome_133 BuildHandshakeState: %v", err)
	}
	if err := uc2.pickTLSVersion(&serverHelloMsg{vers: VersionTLS12, supportedVersion: VersionTLS13}); err != nil {
		t.Fatalf("HelloChrome_133 pickTLSVersion(TLS 1.3) failed after TLS 1.2 preset: %v", err)
	}

	// Incompatible MinVersion > preset MaxVersion must return error and leave sharedCfg intact.
	strictCfg := &Config{ServerName: "example.com", MinVersion: VersionTLS13}
	c3, s3 := net.Pipe()
	defer c3.Close()
	defer s3.Close()
	uc3 := UClient(c3, strictCfg, HelloChrome_62)
	if err := uc3.BuildHandshakeState(); err == nil {
		t.Fatal("expected error when Config.MinVersion=TLS1.3 with TLS1.2-only preset")
	}
	if strictCfg.MinVersion != VersionTLS13 || strictCfg.MaxVersion != 0 {
		t.Fatalf("strictCfg mutated on failed build: min=0x%x max=0x%x", strictCfg.MinVersion, strictCfg.MaxVersion)
	}

	// Concurrent BuildHandshakeState sharing one *Config must be race-free.
	var wg sync.WaitGroup
	ids := []ClientHelloID{HelloChrome_133, HelloFirefox_120, HelloChrome_70, HelloIOS_Auto}
	for i := range 16 {
		wg.Add(1)
		id := ids[i%len(ids)]
		go func() {
			defer wg.Done()
			cc, ss := net.Pipe()
			defer cc.Close()
			defer ss.Close()
			u := UClient(cc, sharedCfg, id)
			_ = u.BuildHandshakeState()
		}()
	}
	wg.Wait()
}

func TestQUICConnStoreSessionNilCacheAndStartMinVersionNoDeadlock(t *testing.T) {
	// QUICConn.StoreSession with nil ClientSessionCache and/or nil SessionState must not panic.
	qc := QUICClient(&QUICConfig{TLSConfig: &Config{ServerName: "example.com"}})
	if err := qc.StoreSession(&SessionState{}); err != nil {
		t.Fatalf("QUICConn.StoreSession(nil cache) = %v, want nil", err)
	}
	if err := qc.StoreSession(nil); err != nil {
		t.Fatalf("QUICConn.StoreSession(nil session) = %v, want nil", err)
	}

	// Start() rejecting MinVersion < VersionTLS13 must not deadlock subsequent SetTransportParameters.
	qcBad := QUICClient(&QUICConfig{TLSConfig: &Config{ServerName: "example.com", MinVersion: VersionTLS12}})
	if err := qcBad.Start(context.Background()); err == nil {
		t.Fatal("QUICConn.Start with MinVersion=TLS1.2 succeeded, want error")
	}
	done := make(chan struct{})
	go func() {
		qcBad.SetTransportParameters([]byte{1, 2, 3})
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("QUICConn.SetTransportParameters deadlocked after failed Start")
	}

	// Same for UQUICConn.
	uqcBad := UQUICClient(&QUICConfig{TLSConfig: &Config{ServerName: "example.com", MinVersion: VersionTLS12}}, HelloChrome_133)
	if err := uqcBad.Start(context.Background()); err == nil {
		t.Fatal("UQUICConn.Start with MinVersion=TLS1.2 succeeded, want error")
	}
	done2 := make(chan struct{})
	go func() {
		uqcBad.SetTransportParameters([]byte{1, 2, 3})
		close(done2)
	}()
	select {
	case <-done2:
	case <-time.After(time.Second):
		t.Fatal("UQUICConn.SetTransportParameters deadlocked after failed Start")
	}
}

func TestFakePSKWithPopulatedCacheDoesNotPopulateHelloPskIdentities(t *testing.T) {
	cache := NewLRUClientSessionCache(4)
	cache.Put("example.com", &ClientSessionState{session: &SessionState{version: VersionTLS13}})

	c, s := net.Pipe()
	defer c.Close()
	defer s.Close()
	uc := UClient(c, &Config{
		ServerName:         "example.com",
		ClientSessionCache: cache,
	}, HelloCustom)
	spec := &ClientHelloSpec{
		CipherSuites: []uint16{TLS_AES_128_GCM_SHA256},
		Extensions: []TLSExtension{
			&SNIExtension{ServerName: "example.com"},
			&SupportedVersionsExtension{Versions: []uint16{VersionTLS13}},
			&SupportedCurvesExtension{Curves: []CurveID{X25519}},
			&KeyShareExtension{KeyShares: []KeyShare{{Group: X25519}}},
			&FakePreSharedKeyExtension{
				Identities: []PskIdentity{{Label: []byte("fake")}},
				Binders:    [][]byte{make([]byte, 32)},
			},
		},
	}
	if err := uc.ApplyPreset(spec); err != nil {
		t.Fatalf("ApplyPreset: %v", err)
	}
	if err := uc.BuildHandshakeState(); err != nil {
		t.Fatalf("BuildHandshakeState: %v", err)
	}
	if len(uc.HandshakeState.Hello.PskIdentities) != 0 {
		t.Fatalf("FakePreSharedKeyExtension populated Hello.PskIdentities (%d), breaking TLS 1.3 HRR", len(uc.HandshakeState.Hello.PskIdentities))
	}
}

func TestDecodeInnerClientHelloRejectsDuplicateAndEmptyOuterExtensions(t *testing.T) {
	// Construct a minimal outer ClientHello containing one extension (SNI = 0x0000).
	var outerB cryptobyte.Builder
	outerB.AddUint8(typeClientHello)
	outerB.AddUint24LengthPrefixed(func(b *cryptobyte.Builder) {
		b.AddUint16(VersionTLS12)
		b.AddBytes(make([]byte, 32))
		b.AddUint8LengthPrefixed(func(b *cryptobyte.Builder) {})
		b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) { b.AddUint16(TLS_AES_128_GCM_SHA256) })
		b.AddUint8LengthPrefixed(func(b *cryptobyte.Builder) { b.AddUint8(0) })
		b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
			b.AddUint16(extensionStatusRequest)
			b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes([]byte{1, 0, 0, 0, 0}) })
		})
	})
	outerRaw, err := outerB.Bytes()
	if err != nil {
		t.Fatalf("outerB: %v", err)
	}
	outer := &clientHelloMsg{original: outerRaw}

	buildEncodedInner := func(outerExtIDs ...uint16) []byte {
		var b cryptobyte.Builder
		b.AddUint16(VersionTLS12)
		b.AddBytes(make([]byte, 32))
		b.AddUint8LengthPrefixed(func(b *cryptobyte.Builder) {})
		b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) { b.AddUint16(TLS_AES_128_GCM_SHA256) })
		b.AddUint8LengthPrefixed(func(b *cryptobyte.Builder) { b.AddUint8(0) })
		b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
			b.AddUint16(extensionECHOuterExtensions)
			b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
				b.AddUint8LengthPrefixed(func(b *cryptobyte.Builder) {
					for _, id := range outerExtIDs {
						b.AddUint16(id)
					}
				})
			})
		})
		out, err := b.Bytes()
		if err != nil {
			t.Fatalf("encodedInner: %v", err)
		}
		return out
	}

	// Duplicate outer extension reference must be rejected.
	if _, err := decodeInnerClientHello(outer, buildEncodedInner(extensionStatusRequest, extensionStatusRequest)); err == nil {
		t.Fatal("decodeInnerClientHello accepted duplicate ech_outer_extensions entry, want error")
	}

	// Empty ech_outer_extensions list must be rejected.
	if _, err := decodeInnerClientHello(outer, buildEncodedInner()); err == nil {
		t.Fatal("decodeInnerClientHello accepted empty ech_outer_extensions list, want error")
	}
}

func TestRemoveSNIExtensionAfterApplyPreset(t *testing.T) {
	c, s := net.Pipe()
	defer c.Close()
	defer s.Close()
	uc := UClient(c, &Config{ServerName: "secret.example.com", InsecureSkipVerify: true}, HelloCustom)
	spec := &ClientHelloSpec{
		CipherSuites: []uint16{TLS_AES_128_GCM_SHA256},
		Extensions: []TLSExtension{
			&SNIExtension{ServerName: "secret.example.com"},
			&SupportedVersionsExtension{Versions: []uint16{VersionTLS13}},
			&SupportedCurvesExtension{Curves: []CurveID{X25519}},
			&KeyShareExtension{KeyShares: []KeyShare{{Group: X25519}}},
		},
	}
	if err := uc.ApplyPreset(spec); err != nil {
		t.Fatalf("ApplyPreset: %v", err)
	}
	if err := uc.RemoveSNIExtension(); err != nil {
		t.Fatalf("RemoveSNIExtension: %v", err)
	}
	for _, ext := range uc.Extensions {
		if _, ok := ext.(*SNIExtension); ok {
			t.Fatal("SNIExtension still present after RemoveSNIExtension() post-ApplyPreset")
		}
	}
	if uc.HandshakeState.Hello.ServerName != "" {
		t.Fatalf("Hello.ServerName = %q, want empty", uc.HandshakeState.Hello.ServerName)
	}
}

func TestLRUSessionCacheDeleteMissingKeyDoesNotEvict(t *testing.T) {
	cache := NewLRUClientSessionCache(1)
	live := &ClientSessionState{session: &SessionState{version: VersionTLS13}}
	cache.Put("live.example.com", live)
	cache.Put("missing.example.com", nil)

	if got, ok := cache.Get("live.example.com"); !ok || got != live {
		t.Fatalf("live entry evicted by Put(missing, nil): got (%v, %v)", got, ok)
	}
	if got, ok := cache.Get("missing.example.com"); ok || got != nil {
		t.Fatalf("missing entry inserted as nil tombstone: got (%v, %v)", got, ok)
	}
}

func TestParseECHExtRejectsTrailingBytes(t *testing.T) {
	valid, err := generateOuterECHExt(1, 0x0001, 0x0001, make([]byte, 32), make([]byte, 16))
	if err != nil {
		t.Fatalf("generateOuterECHExt: %v", err)
	}
	withTrailing := append(append([]byte(nil), valid...), 0xaa)
	if _, _, _, _, _, err := parseECHExt(withTrailing); err == nil {
		t.Fatal("parseECHExt accepted outer ECH extension with trailing garbage bytes")
	}
}

func TestEnableWeakCiphersPreservesOldChaCha20(t *testing.T) {
	orig := utlsSupportedCipherSuites
	defer func() { utlsSupportedCipherSuites = orig }()

	EnableWeakCiphers()
	var foundRSA, foundECDSA, foundWeak bool
	for _, cs := range utlsSupportedCipherSuites {
		switch cs.id {
		case OLD_TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256:
			foundRSA = true
		case OLD_TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256:
			foundECDSA = true
		case DISABLED_TLS_RSA_WITH_AES_256_CBC_SHA256:
			foundWeak = true
		}
	}
	if !foundRSA || !foundECDSA || !foundWeak {
		t.Fatalf("EnableWeakCiphers missing suites: rsaChaCha=%v ecdsaChaCha=%v weak=%v", foundRSA, foundECDSA, foundWeak)
	}
}

