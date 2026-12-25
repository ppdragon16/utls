package tls

import (
	"bytes"
	"io"
	"net"
	"strings"
	"sync"
	"testing"
)

func TestMakeConnWithCompleteHandshakeCBCRoundTrip(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	masterSecret := bytes.Repeat([]byte{0x42}, 48)
	clientRandom := bytes.Repeat([]byte{0x11}, 32)
	serverRandom := bytes.Repeat([]byte{0x22}, 32)

	cli := MakeConnWithCompleteHandshake(c1, VersionTLS12, TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA, masterSecret, clientRandom, serverRandom, true)
	srv := MakeConnWithCompleteHandshake(c2, VersionTLS12, TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA, masterSecret, clientRandom, serverRandom, false)
	if cli == nil || srv == nil {
		t.Fatal("MakeConnWithCompleteHandshake returned nil")
	}

	msg := []byte("hello cbc round15")
	errCh := make(chan error, 1)
	go func() {
		_, err := cli.Write(msg)
		errCh <- err
	}()
	buf := make([]byte, len(msg))
	if _, err := io.ReadFull(srv, buf); err != nil {
		t.Fatalf("server read failed: %v", err)
	}
	if err := <-errCh; err != nil {
		t.Fatalf("client write failed: %v", err)
	}
	if !bytes.Equal(buf, msg) {
		t.Fatalf("got %q, want %q", buf, msg)
	}

	reply := []byte("reply cbc round15")
	go func() {
		_, err := srv.Write(reply)
		errCh <- err
	}()
	rbuf := make([]byte, len(reply))
	if _, err := io.ReadFull(cli, rbuf); err != nil {
		t.Fatalf("client read failed: %v", err)
	}
	if err := <-errCh; err != nil {
		t.Fatalf("server write failed: %v", err)
	}
	if !bytes.Equal(rbuf, reply) {
		t.Fatalf("got %q, want %q", rbuf, reply)
	}
}

func TestClientHelloMarshalWithoutBindersShortOriginalNoPanic(t *testing.T) {
	m := &clientHelloMsg{
		original:   []byte{1, 2, 3},
		pskBinders: [][]byte{make([]byte, 32)},
	}
	if _, err := m.marshalWithoutBinders(); err == nil {
		t.Fatal("expected error when original ClientHello is shorter than bindersLen")
	}
}

func TestALPNAndALPSWireValidationAndConcurrentRead(t *testing.T) {
	// Empty lists must omit the extension cleanly (Len == 0, Read -> 0, io.EOF).
	emptyALPN := &ALPNExtension{}
	if emptyALPN.Len() != 0 {
		t.Fatalf("empty ALPN Len() = %d, want 0", emptyALPN.Len())
	}
	if n, err := emptyALPN.Read(make([]byte, 16)); n != 0 || err != io.EOF {
		t.Fatalf("empty ALPN Read() = (%d, %v), want (0, io.EOF)", n, err)
	}
	emptyALPS := &ApplicationSettingsExtension{}
	if emptyALPS.Len() != 0 {
		t.Fatalf("empty ALPS Len() = %d, want 0", emptyALPS.Len())
	}
	if n, err := emptyALPS.Read(make([]byte, 16)); n != 0 || err != io.EOF {
		t.Fatalf("empty ALPS Read() = (%d, %v), want (0, io.EOF)", n, err)
	}

	// 0xffff-1 total bytes would overflow the outer extension_data length (total+2 > 0xffff).
	var protos []string
	for total := 0; total+256 <= 0xffff-1; total += 256 {
		protos = append(protos, strings.Repeat("a", 255))
	}
	rem := (0xffff - 1) - len(protos)*256
	if rem >= 2 {
		protos = append(protos, strings.Repeat("b", rem-1))
	}
	if err := validateALPNProtocols(protos); err == nil {
		t.Fatal("expected validateALPNProtocols to reject total == 0xffff-1")
	}

	// Concurrent Read on ApplicationSettingsExtension / ApplicationSettingsExtensionNew must be race-free.
	alpsOld := &ApplicationSettingsExtension{SupportedProtocols: []string{"h2"}}
	alpsNew := &ApplicationSettingsExtensionNew{SupportedProtocols: []string{"h2"}}
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(2)
		go func() {
			defer wg.Done()
			buf := make([]byte, alpsOld.Len())
			n, err := alpsOld.Read(buf)
			if err != io.EOF || n != len(buf) {
				t.Errorf("alpsOld.Read: n=%d err=%v", n, err)
			}
		}()
		go func() {
			defer wg.Done()
			buf := make([]byte, alpsNew.Len())
			n, err := alpsNew.Read(buf)
			if err != io.EOF || n != len(buf) {
				t.Errorf("alpsNew.Read: n=%d err=%v", n, err)
			}
		}()
	}
	wg.Wait()
}

func TestGREASEECHInvalidAEADReturnsErrorNoPanic(t *testing.T) {
	g := &GREASEEncryptedClientHelloExtension{
		CandidateCipherSuites: []HPKESymmetricCipherSuite{{KdfId: 1, AeadId: 0xdead}},
		CandidatePayloadLens:  []uint16{128},
	}
	_ = g.Len() // must not panic
	if _, err := g.Read(make([]byte, 512)); err == nil {
		t.Fatal("expected error for invalid GREASE ECH AEAD identifier")
	}
}

func TestReadPskIntoBytesRejectsOverflow(t *testing.T) {
	_, err := readPskIntoBytes(
		make([]byte, 1024),
		[]PskIdentity{{Label: []byte("id")}},
		[][]byte{make([]byte, 256)}, // binder len > 255
	)
	if err == nil {
		t.Fatal("expected error for binder length > 255")
	}
}

func TestQUICTransportParametersExtensionReflectsMutations(t *testing.T) {
	ext := &QUICTransportParametersExtension{
		TransportParameters: TransportParameters{InitialMaxData(1024)},
	}
	firstLen := ext.Len()
	ext.TransportParameters = append(ext.TransportParameters, MaxIdleTimeout(5000))
	secondLen := ext.Len()
	if secondLen <= firstLen {
		t.Fatalf("expected Len() to reflect updated TransportParameters: first=%d second=%d", firstLen, secondLen)
	}
	buf := make([]byte, secondLen)
	n, err := ext.Read(buf)
	if err != io.EOF || n != secondLen {
		t.Fatalf("Read() = (%d, %v), want (%d, io.EOF)", n, err, secondLen)
	}
}

func TestECHEncodedInnerReleasedOnRebuildErrorAndClose(t *testing.T) {
	echList := testValidECHConfigList(t)

	t.Run("second MarshalClientHello releases previous echCtx buffer", func(t *testing.T) {
		c1, c2 := net.Pipe()
		defer c1.Close()
		defer c2.Close()

		cfg := &Config{
			ServerName:                     "secret.internal",
			EncryptedClientHelloConfigList: echList,
		}
		uconn := UClient(c1, cfg, HelloChrome_133)
		if err := uconn.BuildHandshakeState(); err != nil {
			t.Fatal(err)
		}
		firstECH := uconn.echCtx
		if firstECH == nil || firstECH.encodedInnerPool == nil || len(firstECH.encodedInner) == 0 {
			t.Fatalf("expected populated echCtx after first BuildHandshakeState: %+v", firstECH)
		}
		// Trigger a second MarshalClientHello (same path as Handshake() after BuildHandshakeState()).
		if err := uconn.MarshalClientHello(); err != nil {
			t.Fatal(err)
		}
		if uconn.echCtx == firstECH {
			t.Fatal("expected second MarshalClientHello to allocate a fresh echCtx")
		}
		if firstECH.encodedInner != nil || firstECH.encodedInnerPool != nil {
			t.Fatalf("previous echCtx encodedInner was not released on second MarshalClientHello")
		}
		// Close without Handshake() must release the current echCtx too.
		secondECH := uconn.echCtx
		if err := uconn.Close(); err != nil {
			t.Fatal(err)
		}
		if uconn.echCtx != nil {
			t.Fatal("uconn.echCtx must be nil after Close()")
		}
		if secondECH.encodedInner != nil || secondECH.encodedInnerPool != nil {
			t.Fatal("current echCtx encodedInner was not released on Close()")
		}
	})

	t.Run("error in computeAndUpdateOuterECHExtension releases encodedInner", func(t *testing.T) {
		c1, c2 := net.Pipe()
		defer c1.Close()
		defer c2.Close()

		cfg := &Config{
			ServerName:                     "secret.internal",
			EncryptedClientHelloConfigList: echList,
		}
		uconn := UClient(c1, cfg, HelloChrome_133)
		if err := uconn.BuildHandshakeState(); err != nil {
			t.Fatal(err)
		}
		// Strip the ECH extension so computeAndUpdateOuterECHExtension errors
		// after encoding encodedInner into innerPool.
		filtered := uconn.Extensions[:0]
		for _, ext := range uconn.Extensions {
			if _, ok := ext.(EncryptedClientHelloExtension); ok {
				continue
			}
			filtered = append(filtered, ext)
		}
		uconn.Extensions = filtered
		ech, err := uconn.makeECHClientContext()
		if err != nil {
			t.Fatal(err)
		}
		inner, err := uconn.makeECHInnerClientHello()
		if err != nil {
			t.Fatal(err)
		}
		if err := uconn.computeAndUpdateOuterECHExtension(inner, ech, true); err == nil {
			t.Fatal("expected error when EncryptedClientHelloExtension is missing")
		}
		if ech.encodedInner != nil || ech.encodedInnerPool != nil {
			t.Fatal("ech.encodedInner / encodedInnerPool leaked on error path")
		}
		_ = uconn.Close()
	})
}

func TestVersionInformationGREASEIdempotentAcrossCalls(t *testing.T) {
	ext := &QUICTransportParametersExtension{
		TransportParameters: TransportParameters{
			&VersionInformation{
				ChoosenVersion:    VERSION_1,
				AvailableVersions: []uint32{VERSION_1, VERSION_GREASE, VERSION_GREASE},
			},
		},
	}
	first := make([]byte, ext.Len())
	n, err := ext.Read(first)
	if err != io.EOF || n != len(first) {
		t.Fatalf("first Read() = (%d, %v), want (%d, io.EOF)", n, err, len(first))
	}

	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			got := make([]byte, ext.Len())
			n, err := ext.Read(got)
			if err != io.EOF || n != len(got) {
				t.Errorf("Read() = (%d, %v), want (%d, io.EOF)", n, err, len(got))
				return
			}
			if !bytes.Equal(got, first) {
				t.Errorf("non-idempotent QUICTransportParametersExtension across calls: got %x want %x", got, first)
			}
		}()
	}
	wg.Wait()
}
