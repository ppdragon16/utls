package tls

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"io"
	"net"
	"sync"
	"testing"
	"unsafe"

	"github.com/refraction-networking/utls/dicttls"
)

func TestGREASEECHInitAndWriteToUConn(t *testing.T) {
	// 1. Default (empty candidates): 32-byte enc, 128+16=144-byte payload.
	g := &GREASEEncryptedClientHelloExtension{}
	buf := make([]byte, g.Len())
	n, err := g.Read(buf)
	if err != nil && err != io.EOF {
		t.Fatalf("Read: %v", err)
	}
	if n != len(buf) {
		t.Fatalf("Read len = %d, want %d", n, len(buf))
	}
	if gotID := binary.BigEndian.Uint16(buf[0:2]); gotID != utlsExtensionECH {
		t.Fatalf("ext ID = 0x%04x, want 0x%04x", gotID, utlsExtensionECH)
	}
	if buf[4] != OuterClientHello {
		t.Fatalf("chType = %d, want %d", buf[4], OuterClientHello)
	}
	if len(g.EncapsulatedKey) != 32 {
		t.Fatalf("EncapsulatedKey len = %d, want 32", len(g.EncapsulatedKey))
	}
	if len(g.payload) != 144 {
		t.Fatalf("payload len = %d, want 144", len(g.payload))
	}

	// 2. Multi-candidate selection covers candidate sets without big.Int.
	seenCfg := make(map[uint8]bool)
	seenAead := make(map[uint16]bool)
	seenLens := make(map[int]bool)
	for range 64 {
		mc := &GREASEEncryptedClientHelloExtension{
			CandidateConfigIds: []uint8{1, 2, 3},
			CandidateCipherSuites: []HPKESymmetricCipherSuite{
				{KdfId: dicttls.HKDF_SHA256, AeadId: dicttls.AEAD_AES_128_GCM},
				{KdfId: dicttls.HKDF_SHA256, AeadId: dicttls.AEAD_AES_256_GCM},
			},
			CandidatePayloadLens: []uint16{128, 160, 192, 224},
		}
		if err := mc.init(); err != nil {
			t.Fatalf("init: %v", err)
		}
		seenCfg[mc.configId] = true
		seenAead[mc.cipherSuite.AeadId] = true
		seenLens[len(mc.payload)] = true
		if len(mc.EncapsulatedKey) != 32 {
			t.Fatalf("EncapsulatedKey len = %d, want 32", len(mc.EncapsulatedKey))
		}
	}
	if len(seenCfg) < 2 || len(seenAead) < 2 || len(seenLens) < 2 {
		t.Fatalf("expected variation across candidates, got cfg=%v aead=%v lens=%v", seenCfg, seenAead, seenLens)
	}

	// 3. Verify ApplyConfig with HelloChrome_Auto (which includes BoringGREASEECH)
	// does NOT call MarshalClientHelloNoECH (0 GetBuffer calls during ApplyConfig).
	var mu sync.Mutex
	var getCalls int
	origGet, origPut := GetBuffer, PutBuffer
	t.Cleanup(func() { SetBufferPool(origGet, origPut) })
	SetBufferPool(
		func(size int) []byte {
			mu.Lock()
			getCalls++
			mu.Unlock()
			return make([]byte, size)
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
	mu.Lock()
	getCalls = 0
	mu.Unlock()
	if err := uc.ApplyConfig(); err != nil {
		t.Fatalf("ApplyConfig: %v", err)
	}
	mu.Lock()
	gotCalls := getCalls
	mu.Unlock()
	if gotCalls != 0 {
		t.Fatalf("ApplyConfig made %d GetBuffer calls, want 0 (writeToUConn must not marshal ClientHello)", gotCalls)
	}
}

func TestTranscriptMsgOriginalBytesAndRightSizedBuf(t *testing.T) {
	var mu sync.Mutex
	var getCalls, maxRequested int
	origGet, origPut := GetBuffer, PutBuffer
	t.Cleanup(func() { SetBufferPool(origGet, origPut) })
	SetBufferPool(
		func(size int) []byte {
			mu.Lock()
			getCalls++
			if size > maxRequested {
				maxRequested = size
			}
			mu.Unlock()
			return make([]byte, size)
		},
		func([]byte) {},
	)

	// Unmarshaled messages must hit originalBytes() with 0 GetBuffer calls.
	msgs := []handshakeMessage{
		&certificateMsgTLS13{certificate: Certificate{Certificate: [][]byte{{0x30, 0x82, 0x01, 0x00}}}},
		&certificateVerifyMsg{hasSignatureAlgorithm: true, signatureAlgorithm: PSSWithSHA256, signature: bytes.Repeat([]byte{0xaa}, 64)},
		&finishedMsg{verifyData: bytes.Repeat([]byte{0xbb}, 32)},
		&utlsCompressedCertificateMsg{algorithm: uint16(CertCompressionBrotli), uncompressedLength: 10, compressedCertificateMessage: []byte{1, 2, 3}},
	}
	for _, src := range msgs {
		raw, err := src.marshal()
		if err != nil {
			t.Fatalf("marshal %T: %v", src, err)
		}
		var dst handshakeMessage
		switch src.(type) {
		case *certificateMsgTLS13:
			dst = new(certificateMsgTLS13)
		case *certificateVerifyMsg:
			dst = &certificateVerifyMsg{hasSignatureAlgorithm: true}
		case *finishedMsg:
			dst = new(finishedMsg)
		case *utlsCompressedCertificateMsg:
			dst = new(utlsCompressedCertificateMsg)
		}
		if !dst.unmarshal(raw) {
			t.Fatalf("unmarshal %T failed", dst)
		}

		mu.Lock()
		getCalls = 0
		mu.Unlock()

		h1 := sha256.New()
		if err := transcriptMsg(dst, h1); err != nil {
			t.Fatalf("transcriptMsg(%T): %v", dst, err)
		}
		mu.Lock()
		got := getCalls
		mu.Unlock()
		if got != 0 {
			t.Fatalf("transcriptMsg(%T) made %d GetBuffer calls, want 0 (originalBytes)", dst, got)
		}

		h2 := sha256.New()
		h2.Write(raw)
		if !bytes.Equal(h1.Sum(nil), h2.Sum(nil)) {
			t.Fatalf("transcriptMsg(%T) hash mismatch", dst)
		}
	}

	// Fallback path (synthetic, non-unmarshaled) must not request 64 KiB for small messages.
	mu.Lock()
	getCalls, maxRequested = 0, 0
	mu.Unlock()
	if err := transcriptMsg(&finishedMsg{verifyData: make([]byte, 32)}, sha256.New()); err != nil {
		t.Fatalf("transcriptMsg(synthetic finished): %v", err)
	}
	if getCalls != 0 {
		t.Fatalf("synthetic finishedMsg made %d GetBuffer calls, want 0 (stack buffer)", getCalls)
	}

	mu.Lock()
	getCalls, maxRequested = 0, 0
	mu.Unlock()
	if err := transcriptMsg(&certificateVerifyMsg{hasSignatureAlgorithm: true, signatureAlgorithm: PSSWithSHA256, signature: make([]byte, 64)}, sha256.New()); err != nil {
		t.Fatalf("transcriptMsg(synthetic certVerify): %v", err)
	}
	if maxRequested > 2048 {
		t.Fatalf("synthetic certificateVerifyMsg requested %d bytes, want <= 2048", maxRequested)
	}
}

func TestExtSetInlineAndOverflow(t *testing.T) {
	var s extSet
	// Add 24 unique extensions inline (covers Chrome's ~18 extensions without spilling).
	for i := uint16(1); i <= 24; i++ {
		if !s.add(i) {
			t.Fatalf("add(%d) = false, want true", i)
		}
	}
	if s.overflow != nil {
		t.Fatal("extSet spilled to map at 24 extensions")
	}
	// Duplicate detection while still inline.
	if s.add(1) || s.add(24) {
		t.Fatal("duplicate detected as new while inline")
	}
	// 25th spills to map.
	if !s.add(25) {
		t.Fatal("add(25) = false, want true")
	}
	if s.overflow == nil {
		t.Fatal("extSet did not spill to map at 25 extensions")
	}
	// Duplicates of both previously-inline and newly-added IDs must fail.
	if s.add(1) || s.add(24) || s.add(25) {
		t.Fatal("duplicate detected as new after spill")
	}
	if !s.add(26) {
		t.Fatal("add(26) = false, want true")
	}
}

func TestRealECHReusesECHCtxAndFastExtensionsList(t *testing.T) {
	echConfigList, err := hex.DecodeString("0041fe0d003d0100200020204bed0a11fc0dde595a9b78d966b0011128eb83f65d3c91c1cc5ac786cd246f000400010001ff0e6578616d706c652e676f6c616e670000")
	if err != nil {
		t.Fatal(err)
	}

	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	uc := UClient(c1, &Config{
		ServerName:                     "secret.example.com",
		MinVersion:                     VersionTLS13,
		EncryptedClientHelloConfigList: echConfigList,
	}, HelloChrome_Auto)

	if err := uc.applyPresetByID(HelloChrome_Auto); err != nil {
		t.Fatalf("applyPresetByID: %v", err)
	}
	if uc.echCtx == nil {
		t.Fatal("ApplyPreset did not initialize echCtx")
	}
	encapBefore := append([]byte(nil), uc.echCtx.encapsulatedKey...)
	echCtxBefore := uc.echCtx

	if err := uc.ApplyConfig(); err != nil {
		t.Fatalf("ApplyConfig: %v", err)
	}
	if err := uc.MarshalClientHello(); err != nil {
		t.Fatalf("MarshalClientHello: %v", err)
	}
	if uc.echCtx != echCtxBefore || !bytes.Equal(uc.echCtx.encapsulatedKey, encapBefore) {
		t.Fatal("MarshalClientHello recreated echCtx instead of reusing ApplyPreset's echCtx")
	}

	// Verify extensionsList() matches ext.Read wire IDs and makes 0 GetBuffer calls for built-in extensions.
	var mu sync.Mutex
	var getCalls int
	origGet, origPut := GetBuffer, PutBuffer
	t.Cleanup(func() { SetBufferPool(origGet, origPut) })
	SetBufferPool(
		func(size int) []byte {
			mu.Lock()
			getCalls++
			mu.Unlock()
			return make([]byte, size)
		},
		func([]byte) {},
	)

	fastIDs := uc.extensionsList()
	mu.Lock()
	gotCalls := getCalls
	mu.Unlock()
	if gotCalls != 0 {
		t.Fatalf("extensionsList made %d GetBuffer calls for built-in extensions, want 0", gotCalls)
	}

	// Compare against reading wire IDs from each extension directly.
	buf := make([]byte, 4096)
	for i, ext := range uc.Extensions {
		l := ext.Len()
		var want uint16
		if l >= 2 {
			clear(buf[:l])
			_, _ = ext.Read(buf[:l])
			want = binary.BigEndian.Uint16(buf[:2])
		}
		if fastIDs[i] != want {
			t.Fatalf("extension[%d] (%T): fast ID=0x%04x, want 0x%04x", i, ext, fastIDs[i], want)
		}
	}
}

func TestPooledTranscriptNotRetainedAfterTLS13Handshake(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	srv := Server(c1, testConfig.Clone())
	cli := UClient(c2, &Config{ServerName: "example.com", InsecureSkipVerify: true}, HelloChrome_Auto)

	errCh := make(chan error, 1)
	go func() {
		errCh <- srv.Handshake()
	}()
	if err := cli.Handshake(); err != nil {
		t.Fatalf("cli.Handshake: %v", err)
	}
	if err := <-errCh; err != nil {
		t.Fatalf("srv.Handshake: %v", err)
	}
	if cli.HandshakeState.State13.Transcript != nil {
		t.Fatal("cli.HandshakeState.State13.Transcript retained a pooled hash.Hash after handshake")
	}
}

func TestCacheLinePaddingLayout(t *testing.T) {
	if sz := unsafe.Sizeof(certCacheShard{}); sz < 64 {
		t.Fatalf("sizeof(certCacheShard) = %d, want >= 64", sz)
	}
	var c Conn
	readOff := unsafe.Offsetof(c.closed)
	writeOff := unsafe.Offsetof(c.out)
	if writeOff <= readOff || writeOff-readOff < 64 {
		t.Fatalf("Conn read/write fields not separated by cache line: closed@%d out@%d", readOff, writeOff)
	}
}

func TestUConnSizeAndPostHandshakeRelease(t *testing.T) {
	if sz := unsafe.Sizeof(UConn{}); sz > 2688 {
		t.Fatalf("sizeof(UConn) = %d, want <= 2688", sz)
	} else {
		t.Logf("sizeof(UConn) = %d bytes", sz)
	}
	if sz := unsafe.Sizeof(Conn{}); sz > 1024 {
		t.Fatalf("sizeof(Conn) = %d, want <= 1024", sz)
	} else {
		t.Logf("sizeof(Conn) = %d bytes", sz)
	}
	if sz := unsafe.Sizeof(QUICConn{}); sz > 576 {
		t.Fatalf("sizeof(QUICConn) = %d, want <= 576", sz)
	} else {
		t.Logf("sizeof(QUICConn) = %d bytes", sz)
	}

	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	srv := Server(c1, testConfig.Clone())
	cli := UClient(c2, &Config{ServerName: "example.com", InsecureSkipVerify: true}, HelloChrome_133)

	errCh := make(chan error, 1)
	go func() {
		errCh <- srv.Handshake()
	}()
	if err := cli.Handshake(); err != nil {
		t.Fatalf("cli.Handshake: %v", err)
	}
	if err := <-errCh; err != nil {
		t.Fatalf("srv.Handshake: %v", err)
	}

	if cli.clientHelloSpec != nil {
		t.Fatal("clientHelloSpec not cleared after TLS 1.3 handshake")
	}
	if cli.Extensions != nil {
		t.Fatal("Extensions not cleared after TLS 1.3 handshake")
	}
	if cli.mlkemKeyShare != nil {
		t.Fatal("mlkemKeyShare not released after TLS 1.3 handshake")
	}
	if cli.privateHello != nil {
		t.Fatal("privateHello scratch not released after TLS 1.3 handshake")
	}
	if cli.HandshakeState.Hello.cachedPrivateHello != nil {
		t.Fatal("Hello.cachedPrivateHello not cleared after TLS 1.3 handshake")
	}
	if cli.rawHelloBuf != nil || cli.HandshakeState.Hello.Raw != nil {
		t.Fatal("rawHelloBuf not released after TLS 1.3 handshake")
	}
	if cli.HandshakeState.Hello.CipherSuites != nil || cli.HandshakeState.Hello.KeyShares != nil {
		t.Fatal("Hello preset slices not cleared after TLS 1.3 handshake")
	}
	if cli.utls.offeredALPSOld != nil || cli.utls.offeredALPSNew != nil || cli.utls.offeredALPSMask != 0 || cli.utls.localApplicationSettings != nil {
		t.Fatal("ALPS preset references not cleared after TLS 1.3 handshake")
	}
}

func TestUConnTLS12PostHandshakeReleaseAndZeroing(t *testing.T) {
	allZero := func(b []byte) bool {
		for _, v := range b {
			if v != 0 {
				return false
			}
		}
		return true
	}

	for _, tc := range []struct {
		name              string
		reneg             RenegotiationSupport
		keepAfterHS       bool
		wantReturnedCount int
	}{
		{name: "RenegotiateNever", reneg: RenegotiateNever, keepAfterHS: false, wantReturnedCount: 1},
		{name: "RenegotiateOnceAsClient", reneg: RenegotiateOnceAsClient, keepAfterHS: true, wantReturnedCount: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			origGet, origPut := GetBuffer, PutBuffer
			defer func() {
				GetBuffer = origGet
				PutBuffer = origPut
			}()

			var mu sync.Mutex
			var returned [][]byte
			GetBuffer = func(size int) []byte {
				return make([]byte, size)
			}
			PutBuffer = func(b []byte) {
				mu.Lock()
				returned = append(returned, b[:cap(b)])
				mu.Unlock()
			}

			c1, c2 := net.Pipe()
			defer c1.Close()
			defer c2.Close()

			srvCfg := testConfig.Clone()
			srvCfg.MaxVersion = VersionTLS12
			srv := Server(c1, srvCfg)
			cli := UClient(c2, &Config{
				ServerName:         "example.com",
				InsecureSkipVerify: true,
				MaxVersion:         VersionTLS12,
				Renegotiation:      tc.reneg,
			}, HelloChrome_133)

			if err := cli.BuildHandshakeState(); err != nil {
				t.Fatalf("cli.BuildHandshakeState: %v", err)
			}
			if len(cli.rawHelloBuf) == 0 {
				t.Fatal("expected rawHelloBuf populated after BuildHandshakeState")
			}
			rawPtr := &cli.rawHelloBuf[0]

			errCh := make(chan error, 1)
			go func() {
				errCh <- srv.Handshake()
			}()
			if err := cli.Handshake(); err != nil {
				t.Fatalf("cli.Handshake: %v", err)
			}
			if err := <-errCh; err != nil {
				t.Fatalf("srv.Handshake: %v", err)
			}
			if cli.vers != VersionTLS12 {
				t.Fatalf("negotiated version = 0x%x, want TLS 1.2 (0x%x)", cli.vers, VersionTLS12)
			}
			// Check the final rawHelloBuf captured after BuildHandshakeState inside Handshake().
			if tc.keepAfterHS {
				if cli.rawHelloBuf == nil || len(cli.HandshakeState.Hello.Raw) == 0 {
					t.Fatal("expected rawHelloBuf and Hello.Raw retained for renegotiable TLS 1.2 conn")
				}
				rawPtr = &cli.rawHelloBuf[0]
				_ = c1.Close()
				_ = cli.Close()
				if cli.rawHelloBuf != nil || cli.HandshakeState.Hello.Raw != nil {
					t.Fatal("expected rawHelloBuf and Hello.Raw cleared after Close")
				}
			} else {
				if cli.rawHelloBuf != nil || cli.HandshakeState.Hello.Raw != nil {
					t.Fatal("expected rawHelloBuf and Hello.Raw released after non-renegotiable TLS 1.2 handshake")
				}
			}
			mu.Lock()
			defer mu.Unlock()
			found := false
			for _, b := range returned {
				if len(b) > 0 && &b[0] == rawPtr {
					found = true
					if !allZero(b) {
						t.Fatal("rawHelloBuf was not zeroed before PutBuffer")
					}
				}
			}
			if !found {
				t.Fatal("rawHelloBuf was not returned to PutBuffer")
			}
		})
	}
}

type spyRawInputBuffer struct {
	bytesDetachBuf
	growCalls      int
	readFromNCalls int
}

func (s *spyRawInputBuffer) Grow(n int) {
	s.growCalls++
	s.bytesDetachBuf.Grow(n)
}

func (s *spyRawInputBuffer) ReadFromN(r io.Reader, n int) error {
	s.readFromNCalls++
	return nil
}

func TestReadFromUntilMinCapSkipsGrowWhenBuffered(t *testing.T) {
	spy := &spyRawInputBuffer{}
	spy.Write([]byte{0x17, 0x03, 0x03, 0x00, 0x10, 0x01, 0x02}) // 7 bytes buffered (>= 5, < 1536)
	c := &Conn{
		rawInput:  spy,
		rawInputN: spy,
	}
	if err := c.readFromUntilMinCap(bytes.NewReader(nil), 5, 1536); err != nil {
		t.Fatalf("readFromUntilMinCap: %v", err)
	}
	if spy.growCalls != 0 {
		t.Fatalf("Grow called %d times when rawInput.Len() >= n, want 0", spy.growCalls)
	}
	if spy.readFromNCalls != 0 {
		t.Fatalf("ReadFromN called %d times when rawInput.Len() >= n, want 0", spy.readFromNCalls)
	}
}
