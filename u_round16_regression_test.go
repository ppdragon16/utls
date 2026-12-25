package tls

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"hash"
	"io"
	"math/big"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/refraction-networking/utls/internal/quicvarint"
	"golang.org/x/crypto/cryptobyte"
)

func TestUConnSetSessionCacheDoesNotMutateSharedConfig(t *testing.T) {
	origCache := NewLRUClientSessionCache(4)
	sharedCfg := &Config{
		ServerName:         "example.com",
		ClientSessionCache: origCache,
	}

	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c1, c2 := net.Pipe()
			defer c1.Close()
			defer c2.Close()
			uc := UClient(c1, sharedCfg, HelloChrome_Auto)
			localCache := NewLRUClientSessionCache(2)
			uc.SetSessionCache(localCache)
			if uc.effectiveClientSessionCache() != localCache {
				t.Errorf("effectiveClientSessionCache() did not return per-conn cache")
			}
			uc.SetSessionCache(nil)
			if uc.effectiveClientSessionCache() != nil {
				t.Errorf("effectiveClientSessionCache() did not return nil override")
			}
		}()
	}
	wg.Wait()

	if sharedCfg.ClientSessionCache != origCache {
		t.Fatalf("shared Config.ClientSessionCache was mutated")
	}
}

func TestUtlsPreSharedKeyExtensionReadOmitEmptyNilSession(t *testing.T) {
	ext := &UtlsPreSharedKeyExtension{
		OmitEmptyPsk: true,
	}
	ext.Identities = []PskIdentity{{Label: []byte("stale")}}
	ext.Binders = [][]byte{make([]byte, 32)}
	if ext.Len() != 0 {
		t.Fatalf("Len() = %d, want 0 when Session == nil", ext.Len())
	}
	n, err := ext.Read(nil)
	if n != 0 || !errors.Is(err, io.EOF) {
		t.Fatalf("Read(nil) = (%d, %v), want (0, io.EOF)", n, err)
	}
}

func TestExtensionReadOversizeBoundsAndOrder(t *testing.T) {
	grease := &UtlsGREASEExtension{Value: 0x0a0a, Body: make([]byte, 0x10000)}
	if _, err := grease.Read(make([]byte, grease.Len())); err == nil || errors.Is(err, io.EOF) {
		t.Fatalf("UtlsGREASEExtension.Read oversize = %v, want error", err)
	}

	ticket := &SessionTicketExtension{Ticket: make([]byte, 0x10000)}
	if _, err := ticket.Read(make([]byte, ticket.Len())); err == nil || errors.Is(err, io.EOF) {
		t.Fatalf("SessionTicketExtension.Read oversize = %v, want error", err)
	}

	// Oversize validation must happen before buffer-length check and without mutating b.
	small := []byte{0xaa, 0xbb}
	comp := &UtlsCompressCertExtension{Algorithms: make([]CertCompressionAlgo, 128)}
	if _, err := comp.Read(small); err == nil || errors.Is(err, io.ErrShortBuffer) {
		t.Fatalf("UtlsCompressCertExtension.Read oversize on small buf = %v, want non-ErrShortBuffer error", err)
	}
	if small[0] != 0xaa || small[1] != 0xbb {
		t.Fatalf("UtlsCompressCertExtension.Read mutated buffer before returning error")
	}

	modes := &PSKKeyExchangeModesExtension{Modes: make([]uint8, 256)}
	if _, err := modes.Read(small); err == nil || errors.Is(err, io.ErrShortBuffer) {
		t.Fatalf("PSKKeyExchangeModesExtension.Read oversize on small buf = %v, want non-ErrShortBuffer error", err)
	}

	vers := &SupportedVersionsExtension{Versions: make([]uint16, 128)}
	if _, err := vers.Read(small); err == nil || errors.Is(err, io.ErrShortBuffer) {
		t.Fatalf("SupportedVersionsExtension.Read oversize on small buf = %v, want non-ErrShortBuffer error", err)
	}
}

func TestUtlsClientEncryptedExtensionsRejectsDuplicateALPS(t *testing.T) {
	var b cryptobyte.Builder
	b.AddUint8(typeEncryptedExtensions)
	b.AddUint24LengthPrefixed(func(b *cryptobyte.Builder) {
		b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
			b.AddUint16(utlsExtensionApplicationSettings)
			b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes([]byte("a")) })
			b.AddUint16(utlsExtensionApplicationSettingsNew)
			b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes([]byte("b")) })
		})
	})
	raw, err := b.Bytes()
	if err != nil {
		t.Fatalf("build msg: %v", err)
	}
	var m utlsClientEncryptedExtensionsMsg
	if m.unmarshal(raw) {
		t.Fatal("utlsClientEncryptedExtensionsMsg accepted duplicate ALPS extensions")
	}
}

func TestGREASETransportParameterIsGREASEIDBounds(t *testing.T) {
	var g GREASETransportParameter
	if !g.IsGREASEID(27) {
		t.Fatal("IsGREASEID(27) = false, want true")
	}
	overMax := uint64(quicvarint.Max) + 1
	// Advance to a value >= quicvarint.Max+1 matching 27 + 31*k.
	for (overMax-27)%31 != 0 {
		overMax++
	}
	if g.IsGREASEID(overMax) {
		t.Fatalf("IsGREASEID(%d > quicvarint.Max) = true, want false", overMax)
	}
}

type fake32ByteHash struct{}

func (fake32ByteHash) Write(p []byte) (int, error) { return len(p), nil }
func (fake32ByteHash) Sum(b []byte) []byte         { return append(b, make([]byte, 32)...) }
func (fake32ByteHash) Reset()                      {}
func (fake32ByteHash) Size() int                   { return 32 }
func (fake32ByteHash) BlockSize() int              { return 64 }

func TestPooledHashPutRejectsNonStdlibHash(t *testing.T) {
	var fake hash.Hash = fake32ByteHash{}
	PooledHashPut(fake)
	// Drain a few entries and ensure none is fake32ByteHash.
	for range 4 {
		h := PooledHashNew(crypto.SHA256)
		if _, isFake := h.(fake32ByteHash); isFake {
			t.Fatal("PooledHashPut poisoned sha256HashPool with non-SHA256 hash")
		}
		PooledHashPut(h)
	}
}

func TestFinishedHashGetPublicObjNilPrf(t *testing.T) {
	fh := &finishedHash{}
	pub := fh.getPublicObj()
	if pub.Prf != nil {
		t.Fatal("getPublicObj() wrapped nil fh.prf in non-nil closure")
	}
}

func TestHelloGolangTLS13SessionResumption(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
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
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	srvCfg := &Config{
		MinVersion: VersionTLS13,
		MaxVersion: VersionTLS13,
		Certificates: []Certificate{{
			Certificate: [][]byte{der},
			PrivateKey:  key,
		}},
	}
	cache := NewLRUClientSessionCache(4)
	cliCfg := &Config{
		ServerName:         "localhost",
		InsecureSkipVerify: true,
		MinVersion:         VersionTLS13,
		MaxVersion:         VersionTLS13,
		ClientSessionCache: cache,
	}

	handshakeOnce := func() ConnectionState {
		c1, c2 := net.Pipe()
		defer c1.Close()
		defer c2.Close()

		srvErr := make(chan error, 1)
		go func() {
			sc := Server(c2, srvCfg)
			if err := sc.Handshake(); err != nil {
				srvErr <- err
				return
			}
			// Send 1 byte so the client processes NewSessionTicket before closing.
			_, err := sc.Write([]byte{1})
			srvErr <- err
		}()

		uc := UClient(c1, cliCfg, HelloGolang)
		if err := uc.Handshake(); err != nil {
			t.Fatalf("client handshake failed: %v", err)
		}
		var b [1]byte
		if _, err := io.ReadFull(uc, b[:]); err != nil {
			t.Fatalf("client read failed: %v", err)
		}
		if err := <-srvErr; err != nil {
			t.Fatalf("server handshake/write failed: %v", err)
		}
		return uc.ConnectionState()
	}

	st1 := handshakeOnce()
	if st1.Version != VersionTLS13 || st1.DidResume {
		t.Fatalf("first handshake state: version=%x didResume=%v", st1.Version, st1.DidResume)
	}
	st2 := handshakeOnce()
	if st2.Version != VersionTLS13 || !st2.DidResume {
		t.Fatalf("second HelloGolang TLS 1.3 handshake failed to resume: version=%x didResume=%v", st2.Version, st2.DidResume)
	}
}

type growingTransportParam struct {
	calls int
}

func (*growingTransportParam) ID() uint64 { return 0x3f }
func (g *growingTransportParam) Value() []byte {
	g.calls++
	if g.calls == 1 {
		return []byte{1, 2}
	}
	return bytes.Repeat([]byte{0xaa}, 16)
}

func TestQUICTransportParametersExtensionReadRespectsSliceLenCap(t *testing.T) {
	ext := &QUICTransportParametersExtension{
		TransportParameters: TransportParameters{&growingTransportParam{}},
	}
	// First marshaledLen sees 2-byte value -> extLen = 4 + 1(id) + 1(len) + 2(val) = 8.
	backing := bytes.Repeat([]byte{0x5a}, 64)
	sub := backing[:8]
	_, err := ext.Read(sub)
	if !errors.Is(err, io.ErrShortBuffer) {
		t.Fatalf("Read err = %v, want io.ErrShortBuffer", err)
	}
	for i := 8; i < len(backing); i++ {
		if backing[i] != 0x5a {
			t.Fatalf("Read overwrote caller backing slice past len(b) at index %d: got 0x%x, want 0x5a", i, backing[i])
		}
	}
}
