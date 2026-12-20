package tls

import (
	"bytes"
	"compress/zlib"
	"crypto/x509"
	"encoding/pem"
	"net"
	"sync"
	"testing"

	"github.com/andybalholm/brotli"
	"github.com/klauspost/compress/zstd"
)

func TestDecompressCertPooledAllAlgos(t *testing.T) {
	p, _ := pem.Decode([]byte(rsaCertPEM))
	if p == nil {
		t.Fatal("failed to decode rsaCertPEM")
	}
	cert, err := x509.ParseCertificate(p.Bytes)
	if err != nil {
		t.Fatalf("ParseCertificate: %v", err)
	}
	origMsg := &certificateMsgTLS13{
		certificate: Certificate{
			Certificate: [][]byte{cert.Raw},
		},
	}
	fullWire, err := origMsg.marshal()
	if err != nil {
		t.Fatalf("marshal certMsg: %v", err)
	}
	body := fullWire[4:] // without 4-byte handshake header

	compressors := []struct {
		name     string
		alg      CertCompressionAlgo
		compress func([]byte) ([]byte, error)
	}{
		{
			name: "brotli",
			alg:  CertCompressionBrotli,
			compress: func(in []byte) ([]byte, error) {
				var buf bytes.Buffer
				w := brotli.NewWriter(&buf)
				if _, err := w.Write(in); err != nil {
					return nil, err
				}
				if err := w.Close(); err != nil {
					return nil, err
				}
				return buf.Bytes(), nil
			},
		},
		{
			name: "zlib",
			alg:  CertCompressionZlib,
			compress: func(in []byte) ([]byte, error) {
				var buf bytes.Buffer
				w := zlib.NewWriter(&buf)
				if _, err := w.Write(in); err != nil {
					return nil, err
				}
				if err := w.Close(); err != nil {
					return nil, err
				}
				return buf.Bytes(), nil
			},
		},
		{
			name: "zstd",
			alg:  CertCompressionZstd,
			compress: func(in []byte) ([]byte, error) {
				var buf bytes.Buffer
				w, err := zstd.NewWriter(&buf)
				if err != nil {
					return nil, err
				}
				if _, err := w.Write(in); err != nil {
					return nil, err
				}
				if err := w.Close(); err != nil {
					return nil, err
				}
				return buf.Bytes(), nil
			},
		},
	}

	for _, tc := range compressors {
		t.Run(tc.name, func(t *testing.T) {
			comp, err := tc.compress(body)
			if err != nil {
				t.Fatalf("compress: %v", err)
			}
			// Run multiple times to exercise pooled reader reuse.
			for range 5 {
				c := &Conn{conn: &discardConn{}, config: &Config{}}
				uc := &UConn{Conn: c, certCompressionAlgs: []CertCompressionAlgo{tc.alg}}
				hs := &clientHandshakeStateTLS13{c: c, uconn: uc}
				got, err := hs.decompressCert(utlsCompressedCertificateMsg{
					algorithm:                    uint16(tc.alg),
					uncompressedLength:           uint32(len(body)),
					compressedCertificateMessage: comp,
				})
				if err != nil {
					t.Fatalf("decompressCert: %v", err)
				}
				if len(got.certificate.Certificate) != 1 || !bytes.Equal(got.certificate.Certificate[0], cert.Raw) {
					t.Fatal("decompressed certificate does not match original")
				}
			}

			// Verify truncated / mismatched uncompressedLength fails with error.
			c := &Conn{conn: &discardConn{}, config: &Config{}}
			uc := &UConn{Conn: c, certCompressionAlgs: []CertCompressionAlgo{tc.alg}}
			hs := &clientHandshakeStateTLS13{c: c, uconn: uc}
			if _, err := hs.decompressCert(utlsCompressedCertificateMsg{
				algorithm:                    uint16(tc.alg),
				uncompressedLength:           uint32(len(body) + 100),
				compressedCertificateMessage: comp,
			}); err == nil {
				t.Fatal("expected error for oversized uncompressedLength, got nil")
			}
		})
	}
}

func TestMarshalClientHelloNoECHZeroPerExtBuf(t *testing.T) {
	var mu sync.Mutex
	var getCalls int
	origGet, origPut := GetBuffer, PutBuffer
	t.Cleanup(func() { SetBufferPool(origGet, origPut) })
	SetBufferPool(
		func(n int) []byte {
			mu.Lock()
			getCalls++
			mu.Unlock()
			return make([]byte, n)
		},
		func([]byte) {},
	)

	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()
	uc := UClient(c1, &Config{ServerName: "example.com"}, HelloChrome_Auto)
	if err := uc.applyPresetByID(HelloChrome_Auto); err != nil {
		t.Fatalf("applyPresetByID: %v", err)
	}
	if err := uc.ApplyConfig(); err != nil {
		t.Fatalf("ApplyConfig: %v", err)
	}
	mu.Lock()
	getCalls = 0
	mu.Unlock()
	if err := uc.MarshalClientHelloNoECH(); err != nil {
		t.Fatalf("MarshalClientHelloNoECH: %v", err)
	}
	mu.Lock()
	got := getCalls
	mu.Unlock()
	if got != 1 {
		t.Fatalf("MarshalClientHelloNoECH made %d GetBuffer calls, want 1 (rawBuf only)", got)
	}
}

func TestWriteRecordRightSizedScratch(t *testing.T) {
	var mu sync.Mutex
	var maxRequested int
	origGet, origPut := GetBuffer, PutBuffer
	t.Cleanup(func() { SetBufferPool(origGet, origPut) })
	SetBufferPool(
		func(n int) []byte {
			mu.Lock()
			if n > maxRequested {
				maxRequested = n
			}
			mu.Unlock()
			return make([]byte, n)
		},
		func([]byte) {},
	)

	c := NewTLSConn(&discardConn{}, &Config{}, true)
	c.vers = VersionTLS13
	c.out.Lock()
	_, err := c.writeRecordLocked(recordTypeApplicationData, []byte("hello world"))
	c.out.Unlock()
	if err != nil {
		t.Fatalf("writeRecordLocked: %v", err)
	}
	if maxRequested > 512 {
		t.Fatalf("small writeRecordLocked requested %d bytes, want <= 512", maxRequested)
	}

	// Verify finishedMsg writeHandshakeRecord uses stack buffer (0 GetBuffer for marshal).
	mu.Lock()
	maxRequested = 0
	mu.Unlock()
	if _, err := c.writeHandshakeRecord(&finishedMsg{verifyData: make([]byte, 32)}, nil); err != nil {
		t.Fatalf("writeHandshakeRecord(finished): %v", err)
	}
	if maxRequested > 512 {
		t.Fatalf("writeHandshakeRecord(finished) requested %d bytes, want <= 512", maxRequested)
	}
}

type resetCountingBuf struct {
	bytesDetachBuf
	resets int
}

func (b *resetCountingBuf) Reset() {
	b.resets++
	b.bytesDetachBuf.Reset()
}

func TestIdleReadResetsRawInput(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	srv := Server(c1, testConfig.Clone())
	cli := UClient(c2, &Config{ServerName: "example.com", InsecureSkipVerify: true}, HelloChrome_Auto)

	cliRaw := &resetCountingBuf{}
	cliHand := &resetCountingBuf{}
	cli.rawInput = cliRaw
	cli.hand = cliHand
	cli.rawInputN = nil

	errCh := make(chan error, 1)
	go func() {
		if err := srv.Handshake(); err != nil {
			errCh <- err
			return
		}
		_, err := srv.Write([]byte("ping"))
		errCh <- err
	}()

	if err := cli.Handshake(); err != nil {
		t.Fatalf("cli.Handshake: %v", err)
	}
	if cli.echCtx != nil {
		t.Fatal("cli.echCtx not nil after handshake")
	}
	// After handshake completes with empty hand, hand must be reset.
	if cliHand.resets == 0 {
		t.Fatal("cli.hand was not reset after handshake")
	}

	rawResetsBeforeRead := cliRaw.resets
	var buf [32]byte
	n, err := cli.Read(buf[:])
	if err != nil {
		t.Fatalf("cli.Read: %v", err)
	}
	if string(buf[:n]) != "ping" {
		t.Fatalf("got %q, want %q", buf[:n], "ping")
	}
	if err := <-errCh; err != nil {
		t.Fatalf("server error: %v", err)
	}
	if cliRaw.Len() == 0 && cliRaw.resets <= rawResetsBeforeRead {
		t.Fatal("idle cli.rawInput was not reset after draining Read")
	}
}
