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
