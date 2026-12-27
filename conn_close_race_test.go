package tls

import (
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// testPooled mirrors pool.PooledBuffer's ownership-relevant behavior so the
// tests exercise the same code paths as production (dae injects
// pool.PooledBuffer via NewBytesBufferFunc; the tests can't import
// outbound/pool — it would be an import cycle).
//
//   - ReadFromN slices the backing array with the cap-hold pattern that made
//     an out-of-band Reset panic ("slice bounds [:16384] with capacity 0").
//   - Reset models returning the array to the pool (sets recycled, nils buf).
type testPooled struct {
	mu        sync.Mutex // guards buf only: ReadFromN holds it across the blocking read
	buf       []byte
	recycled  atomic.Bool
	resets    atomic.Int32
	abandoned atomic.Int32
}

func (b *testPooled) Len() int { return len(b.buf) }
func (b *testPooled) Bytes() []byte {
	return b.buf
}
func (b *testPooled) Next(n int) []byte {
	if n > len(b.buf) {
		n = len(b.buf)
	}
	d := b.buf[:n]
	b.buf = b.buf[n:]
	return d
}
func (b *testPooled) Read(p []byte) (int, error) {
	if len(b.buf) == 0 {
		return 0, io.EOF
	}
	n := copy(p, b.buf)
	b.buf = b.buf[n:]
	return n, nil
}
func (b *testPooled) Write(p []byte) (int, error) {
	b.buf = append(b.buf, p...)
	return len(p), nil
}
func (b *testPooled) ReadFrom(r io.Reader) (int64, error) {
	var total int64
	buf := make([]byte, 4096)
	for {
		n, err := r.Read(buf)
		total += int64(n)
		b.buf = append(b.buf, buf[:n]...)
		if err != nil {
			if err == io.EOF {
				return total, nil
			}
			return total, err
		}
	}
}
func (b *testPooled) Grow(n int) {
	if cap(b.buf)-len(b.buf) >= n {
		return
	}
	newBuf := make([]byte, len(b.buf), len(b.buf)+n)
	copy(newBuf, b.buf)
	b.buf = newBuf
}
func (b *testPooled) Reset() {
	// Count before publishing the flag so a reader that observes recycled
	// also observes the reset count (the two atomics are not a pair).
	b.resets.Add(1)
	b.recycled.Store(true)
	b.mu.Lock()
	b.buf = nil
	b.mu.Unlock()
}

func (b *testPooled) Abandon() { b.abandoned.Add(1) }

func (b *testPooled) wasRecycled() bool  { return b.recycled.Load() }
func (b *testPooled) wasAbandoned() bool { return b.abandoned.Load() > 0 }

func (b *testPooled) resetCount() int { return int(b.resets.Load()) }
func (b *testPooled) Detach() []byte {
	d := b.buf
	b.buf = nil
	return d
}
func (b *testPooled) ReadFromN(r io.Reader, n int) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	needs := n - len(b.buf)
	if needs <= 0 {
		return nil
	}
	m := len(b.buf)
	if cap(b.buf)-m < needs+512 {
		nb := make([]byte, m+needs+512)
		copy(nb, b.buf)
		b.buf = nb
	}
	b.buf = b.buf[:m+needs]
	c := cap(b.buf)
	held := b.buf // reader keeps this slice across the blocking r.Read
	_, err := io.ReadFull(r, held[m:c])
	return err
}

// Guards the production panic:
//
//	panic: runtime error: slice bounds out of range [:16384] with capacity 0
//	  pool.(*PooledBuffer).ReadFromN (pooledbuf.go:131)
//	  utls.(*Conn).readFromUntil -> readRecordOrCCS -> (*UConn).Read
//	  (observed via smux.recvLoop -> vless.ReadRespHeader in dae)
//
// Upstream semantics interlock Close with Write only, so a Close may run
// concurrently with a Read blocked in ReadFromN. Close therefore recycles
// rawInput/hand only when it can take the read mutex (c.in.TryLock); if a
// Read is in flight the buffers are left to the GC instead of being
// returned to the pool under a live reader.

// No read in flight: Close must recycle — this is the pool hit-rate
// recovery (the 16K bucket sat at 77% while Close skipped recycling).
func TestCloseRecyclesRawInputWhenIdle(t *testing.T) {
	c1, _ := net.Pipe()
	c := &Conn{conn: c1, config: &Config{}, isClient: true}
	pb := &testPooled{}
	c.rawInput = pb
	c.hand = &testPooled{}
	pb.Write(make([]byte, 100))

	if err := c.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if !pb.wasRecycled() {
		t.Fatal("Close with no read in flight did not recycle rawInput — pool hit-rate regression")
	}
	if got := pb.resetCount(); got != 1 {
		t.Fatalf("rawInput reset %d times, want 1", got)
	}
}

// Read in flight: Close must not recycle while the reader holds c.in (TryLock
// fails), the pending reader must return cleanly — no use-after-put panic, no
// race — and once the reader releases the buffers must still be recycled by
// the background retry instead of being dropped to the GC.
//
// slowCloseConn makes Close() not wake the reader, so the reader stays
// parked inside ReadFromN holding c.in — the exact production geometry
// (smux recvLoop parked in vless.Read while the relay tears the conn down).
type slowCloseConn struct {
	net.Conn
	closeReq chan struct{}
}

func (c *slowCloseConn) Close() error {
	select {
	case <-c.closeReq:
	default:
		close(c.closeReq)
	}
	return nil
}

func TestCloseWhileReadInFlightSkipsRecycle(t *testing.T) {
	for i := 0; i < 50; i++ {
		c1, c2 := net.Pipe()
		sc := &slowCloseConn{Conn: c1, closeReq: make(chan struct{})}
		c := &Conn{conn: sc, config: &Config{}, isClient: true}
		pb := &testPooled{}
		c.rawInput = pb
		c.hand = &testPooled{}
		c.rawInputN, _ = c.rawInput.(interface {
			ReadFromN(r io.Reader, n int) error
		})

		done := make(chan struct{})
		go func() {
			defer close(done)
			// Mirror production: Conn.Read / UConn.Read hold c.in for the whole
			// read path and release via defer c.unlockRead().
			c.in.Lock()
			defer c.unlockRead()
			_ = c.readFromUntil(c1, 16384)
		}()

		// Wait until the reader is parked holding c.in, then Close: the
		// deferred TryLock must fail immediately (zero sleep) and hand off
		// recycling to the reader's unlockRead().
		time.Sleep(2 * time.Millisecond)
		start := time.Now()
		if err := c.Close(); err != nil {
			t.Fatalf("iteration %d: Close: %v", i, err)
		}
		if elapsed := time.Since(start); elapsed > 50*time.Millisecond {
			t.Fatalf("iteration %d: Close slept unexpectedly (%v)", i, elapsed)
		}
		if pb.wasRecycled() {
			t.Fatalf("iteration %d: Close recycled rawInput while a Read was in flight", i)
		}

		c2.Close() // now wake the reader -> unlockRead recycles immediately
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Fatalf("iteration %d: Read did not return", i)
		}
		if !pb.wasRecycled() {
			t.Fatalf("iteration %d: buffers were not recycled by reader handoff", i)
		}
		if got := pb.resetCount(); got != 1 {
			t.Fatalf("iteration %d: rawInput reset %d times, want 1", i, got)
		}
	}
}

// TestCloseRecyclesAfterReaderReleases pins the common production case
// (relay error teardown while a Read is parked): the reader wakes when the
// underlying conn drops and releases c.in within Close's bounded retry
// window, so Close recycles anyway instead of leaving the buffers to the GC.
func TestCloseRecyclesAfterReaderReleases(t *testing.T) {
	c1, _ := net.Pipe()
	c := &Conn{conn: c1, config: &Config{}, isClient: true}
	pb := &testPooled{}
	c.rawInput = pb
	c.hand = &testPooled{}
	c.rawInputN, _ = c.rawInput.(interface {
		ReadFromN(r io.Reader, n int) error
	})

	readerStarted := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		c.in.Lock() // mirror Conn.Read: hold c.in while parked and release via unlockRead
		close(readerStarted)
		_ = c.readFromUntil(c1, 16384) // blocks in ReadFromN on the pipe
		c.unlockRead()
	}()
	<-readerStarted

	closeDone := make(chan error, 1)
	go func() { closeDone <- c.Close() }() // sets activeCall bit 0, closes c1, TryLock
	if err := <-closeDone; err != nil {
		t.Fatalf("Close: %v", err)
	}
	<-done
	if !pb.wasRecycled() {
		t.Fatal("buffers were not recycled after reader handoff")
	}
	if got := pb.resetCount(); got != 1 {
		t.Fatalf("rawInput reset %d times, want 1", got)
	}
}

// TestCloseRepeatedCallsRecycleOnce verifies that repeated Close calls while a
// reader is in flight return net.ErrClosed and recycle rawInput/hand exactly
// once when the reader releases c.in.
func TestCloseRepeatedCallsRecycleOnce(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c2.Close()
	sc := &slowCloseConn{Conn: c1, closeReq: make(chan struct{})}
	c := &Conn{conn: sc, config: &Config{}, isClient: true}
	pb := &testPooled{}
	hand := &testPooled{}
	c.rawInput = pb
	c.hand = hand
	c.rawInputN, _ = c.rawInput.(interface {
		ReadFromN(r io.Reader, n int) error
	})

	c.in.Lock()

	if err := c.Close(); err != nil {
		t.Fatalf("first Close: %v", err)
	}
	for i := range 5 {
		if err := c.Close(); err != net.ErrClosed {
			t.Fatalf("Close #%d = %v, want net.ErrClosed", i+2, err)
		}
	}
	if pb.wasRecycled() || hand.wasRecycled() {
		t.Fatal("Close recycled buffers while reader still held c.in")
	}

	c.unlockRead()

	if got := pb.resetCount(); got != 1 {
		t.Fatalf("rawInput reset %d times, want 1", got)
	}
	if got := hand.resetCount(); got != 1 {
		t.Fatalf("hand reset %d times, want 1", got)
	}
}

func TestUConnCloseRawHelloOwnership(t *testing.T) {
	var mu sync.Mutex
	pooled := make(map[*byte]int)

	origGet, origPut := GetBuffer, PutBuffer
	t.Cleanup(func() {
		SetBufferPool(origGet, origPut)
	})
	SetBufferPool(
		func(size int) []byte {
			b := make([]byte, size)
			if size > 0 {
				mu.Lock()
				pooled[&b[0]] = 1
				mu.Unlock()
			}
			return b
		},
		func(b []byte) {
			if cap(b) == 0 {
				return
			}
			ptr := &b[:1][0]
			mu.Lock()
			defer mu.Unlock()
			cnt, ok := pooled[ptr]
			if !ok {
				t.Errorf("PutBuffer called with non-pooled buffer (len=%d cap=%d)", len(b), cap(b))
				return
			}
			if cnt <= 0 {
				t.Errorf("PutBuffer called more than once for buffer %p", ptr)
				return
			}
			pooled[ptr] = cnt - 1
		},
	)

	t.Run("concurrent_close", func(t *testing.T) {
		c1, c2 := net.Pipe()
		defer c2.Close()
		uc := UClient(c1, &Config{ServerName: "example.com"}, HelloChrome_Auto)
		if err := uc.BuildHandshakeState(); err != nil {
			t.Fatalf("BuildHandshakeState: %v", err)
		}
		var wg sync.WaitGroup
		for range 8 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				_ = uc.Close()
			}()
		}
		wg.Wait()
	})

	t.Run("close_races_handshake", func(t *testing.T) {
		c1, c2 := net.Pipe()
		defer c2.Close()
		uc := UClient(c1, &Config{ServerName: "example.com", InsecureSkipVerify: true}, HelloChrome_Auto)
		hsDone := make(chan error, 1)
		go func() {
			hsDone <- uc.Handshake()
		}()
		// Read the ClientHello bytes so handshake is actively in flight waiting for ServerHello.
		buf := make([]byte, 4096)
		_ = c2.SetReadDeadline(time.Now().Add(2 * time.Second))
		if _, err := c2.Read(buf); err != nil {
			t.Fatalf("peer read ClientHello: %v", err)
		}
		_ = uc.Close()
		<-hsDone
		// A second Close must not resurrect or double-put Hello.Raw.
		_ = uc.Close()
		if uc.HandshakeState.Hello.Raw != nil {
			t.Fatal("HandshakeState.Hello.Raw still populated after handshake abort and Close")
		}
	})

	t.Run("hello_golang_non_pooled", func(t *testing.T) {
		c1, c2 := net.Pipe()
		defer c2.Close()
		uc := UClient(c1, &Config{ServerName: "example.com"}, HelloGolang)
		if err := uc.BuildHandshakeState(); err != nil {
			t.Fatalf("BuildHandshakeState: %v", err)
		}
		uc.HandshakeState.Hello.Raw = []byte("non-pooled-client-hello")
		_ = uc.Close()
	})

	t.Run("nil_hello", func(t *testing.T) {
		c1, c2 := net.Pipe()
		defer c2.Close()
		uc := UClient(c1, &Config{ServerName: "example.com"}, HelloChrome_Auto)
		uc.HandshakeState.Hello = nil
		_ = uc.Close()
	})

	mu.Lock()
	defer mu.Unlock()
	for ptr, cnt := range pooled {
		if cnt != 0 {
			t.Errorf("pooled buffer %p leaked with remaining count %d", ptr, cnt)
		}
	}
}

func TestCloseRealReadHandoff(t *testing.T) {
	for i := range 20 {
		c1, c2 := net.Pipe()
		c := &Conn{conn: c1, config: &Config{}, isClient: true, closeNotifySent: true}
		c.isHandshakeComplete.Store(true)
		pb := &testPooled{}
		hand := &testPooled{}
		c.rawInput = pb
		c.hand = hand
		c.rawInputN, _ = c.rawInput.(interface {
			ReadFromN(r io.Reader, n int) error
		})

		done := make(chan struct{})
		go func() {
			defer close(done)
			var buf [64]byte
			_, _ = c.Read(buf[:])
		}()

		time.Sleep(time.Millisecond)
		start := time.Now()
		if err := c.Close(); err != nil {
			t.Fatalf("iteration %d: Close: %v", i, err)
		}
		if elapsed := time.Since(start); elapsed > 50*time.Millisecond {
			t.Fatalf("iteration %d: Close took %v, expected zero sleep", i, elapsed)
		}
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Fatalf("iteration %d: Read did not return", i)
		}
		_ = c2.Close()
		if !pb.wasRecycled() || !hand.wasRecycled() {
			t.Fatalf("iteration %d: buffers not recycled (raw=%v hand=%v)", i, pb.wasRecycled(), hand.wasRecycled())
		}
		if got := pb.resetCount(); got != 1 {
			t.Fatalf("iteration %d: rawInput reset %d times, want 1", i, got)
		}
	}
}

func TestCloseRacesTLS13HandshakeAndRead(t *testing.T) {
	t.Run("close_races_tls13_handshake", func(t *testing.T) {
		serverCfg := testConfig.Clone()
		serverCfg.MinVersion = VersionTLS13
		serverCfg.MaxVersion = VersionTLS13
		clientCfg := &Config{
			InsecureSkipVerify: true,
			MinVersion:         VersionTLS13,
			MaxVersion:         VersionTLS13,
		}

		for i := range 32 {
			c1, c2 := localPipe(t)
			srv := Server(c2, serverCfg)
			cli := Client(c1, clientCfg)

			var wg sync.WaitGroup
			wg.Add(3)
			go func() {
				defer wg.Done()
				_ = srv.Handshake()
			}()
			go func() {
				defer wg.Done()
				_ = cli.Handshake()
			}()
			go func() {
				defer wg.Done()
				// Stagger Close slightly across iterations to exercise the
				// window where Handshake() holds c.in (and not c.out) while
				// installing TLS 1.3 handshake/app traffic secrets.
				if d := time.Duration(i%8) * 50 * time.Microsecond; d > 0 {
					time.Sleep(d)
				}
				if i%2 == 0 {
					_ = srv.Close()
					_ = cli.Close()
				} else {
					_ = cli.Close()
					_ = srv.Close()
				}
			}()
			wg.Wait()
		}
	})

	t.Run("close_races_finishing_read_sends_close_notify", func(t *testing.T) {
		serverCfg := testConfig.Clone()
		serverCfg.MinVersion = VersionTLS13
		serverCfg.MaxVersion = VersionTLS13
		clientCfg := &Config{
			InsecureSkipVerify: true,
			MinVersion:         VersionTLS13,
			MaxVersion:         VersionTLS13,
		}

		for i := range 32 {
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatalf("listen: %v", err)
			}
			srvErr := make(chan error, 1)
			go func() {
				raw, err := ln.Accept()
				if err != nil {
					srvErr <- err
					return
				}
				srv := Server(raw, serverCfg)
				if err := srv.Handshake(); err != nil {
					_ = srv.Close()
					srvErr <- err
					return
				}
				if _, err := srv.Write([]byte("ping")); err != nil {
					_ = srv.Close()
					srvErr <- err
					return
				}
				// Drain until client sends close_notify (EOF) or closes.
				var buf [16]byte
				_, _ = srv.Read(buf[:])
				_ = srv.Close()
				srvErr <- nil
			}()

			raw, err := net.Dial("tcp", ln.Addr().String())
			if err != nil {
				_ = ln.Close()
				t.Fatalf("dial: %v", err)
			}
			cli := Client(raw, clientCfg)
			if err := cli.Handshake(); err != nil {
				_ = cli.Close()
				_ = ln.Close()
				t.Fatalf("iteration %d: client handshake: %v", i, err)
			}

			readDone := make(chan struct{})
			go func() {
				defer close(readDone)
				var buf [16]byte
				_, _ = cli.Read(buf[:])
			}()

			// Race Close() against Read() finishing and calling unlockRead().
			if err := cli.Close(); err != nil {
				<-readDone
				<-srvErr
				_ = ln.Close()
				t.Fatalf("iteration %d: Close returned unexpected error: %v", i, err)
			}
			<-readDone
			if err := <-srvErr; err != nil {
				_ = ln.Close()
				t.Fatalf("iteration %d: server error: %v", i, err)
			}
			_ = ln.Close()
		}
	})
}

// TestCloseWhileWriteInFlightRecyclesOutCipher verifies that when Close runs
// concurrently with a blocked Write (so Close's c.out.TryLock misses), Write's
// unlockWrite recycles c.out.cipher and wipes c.out.trafficSecret immediately
// after releasing c.out.
func TestCloseWhileWriteInFlightRecyclesOutCipher(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c2.Close()

	c := Client(c1, &Config{})
	c.vers = VersionTLS13
	c.isHandshakeComplete.Store(true)
	secret := []byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}
	c.out.cipher = xorNonceAEADPool.Get().(*xorNonceAEAD)
	c.out.trafficSecret = secret

	// Simulate an in-flight Write that holds activeCall (+2) and c.out.
	c.activeCall.Add(2)
	c.out.Lock()

	if err := c.Close(); err != nil {
		c.unlockWrite()
		c.activeCall.Add(-2)
		t.Fatalf("Close: %v", err)
	}
	// Close skipped c.out because Write still held it.
	if c.out.cipher == nil {
		c.unlockWrite()
		c.activeCall.Add(-2)
		t.Fatal("Close unexpectedly cleared c.out.cipher while c.out was held")
	}

	c.unlockWrite()
	c.activeCall.Add(-2)

	if c.out.cipher != nil {
		t.Fatal("unlockWrite did not recycle c.out.cipher")
	}
	if c.out.trafficSecret != nil {
		t.Fatal("unlockWrite did not clear c.out.trafficSecret")
	}
	for i, b := range secret {
		if b != 0 {
			t.Fatalf("secret[%d] = %d, want 0 (wiped)", i, b)
		}
	}

	// Verify post-recycle read-side c.out operations never write plaintext.
	var written atomic.Int32
	c.conn = &countingWriteConn{Conn: c1, writes: &written}
	c.cipherSuite = TLS_AES_128_GCM_SHA256
	c.in.trafficSecret = make([]byte, 32)
	if err := c.handleKeyUpdate(&keyUpdateMsg{updateRequested: true}); err != nil {
		t.Fatalf("handleKeyUpdate after recycle: %v", err)
	}
	if err := c.sendAlert(alertUnexpectedMessage); err != net.ErrClosed {
		t.Fatalf("sendAlert after recycle = %v, want net.ErrClosed", err)
	}
	if err := c.beginRenegotiation(); err != net.ErrClosed {
		t.Fatalf("beginRenegotiation after recycle = %v, want net.ErrClosed", err)
	}
	if n := written.Load(); n != 0 {
		t.Fatalf("wrote %d bytes to underlying conn after c.out recycle, want 0", n)
	}
}

type countingWriteConn struct {
	net.Conn
	writes *atomic.Int32
}

func (c *countingWriteConn) Write(p []byte) (int, error) {
	c.writes.Add(int32(len(p)))
	return len(p), nil
}

func TestDrainVisionReadBuffersAndCloseRace(t *testing.T) {
	// Sequential drain across both input and rawInput must copy all bytes in
	// order, recycle rawInput immediately once drained, and report done=true.
	c1, c2 := net.Pipe()
	defer c2.Close()
	c := &Conn{conn: c1, config: &Config{}, isClient: true}
	pb := &testPooled{}
	c.rawInput = pb
	c.hand = &testPooled{}
	c.input.Reset([]byte("hello "))
	_, _ = pb.Write([]byte("world"))

	var out []byte
	buf := make([]byte, 4)
	for {
		n, done, err := c.DrainVisionReadBuffers(buf)
		if err != nil {
			t.Fatalf("DrainVisionReadBuffers: %v", err)
		}
		out = append(out, buf[:n]...)
		if done {
			break
		}
	}
	if string(out) != "hello world" {
		t.Fatalf("drained %q, want %q", string(out), "hello world")
	}
	if !pb.wasRecycled() {
		t.Fatal("DrainVisionReadBuffers did not reset rawInput once drained")
	}
	_ = c.Close()

	// Concurrent DrainVisionReadBuffers + Close must never race or panic.
	for i := 0; i < 64; i++ {
		p1, p2 := net.Pipe()
		rc := &Conn{conn: p1, config: &Config{}, isClient: true}
		rpb := &testPooled{}
		rc.rawInput = rpb
		rc.hand = &testPooled{}
		rc.input.Reset([]byte("abc"))
		_, _ = rpb.Write([]byte("defghijklm"))

		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			tmp := make([]byte, 4)
			for {
				_, done, err := rc.DrainVisionReadBuffers(tmp)
				if done || err != nil {
					return
				}
			}
		}()
		go func() {
			defer wg.Done()
			_ = rc.Close()
		}()
		wg.Wait()
		_ = p2.Close()
		if !rpb.wasRecycled() {
			t.Fatalf("iter %d: rawInput was not recycled after DrainVisionReadBuffers + Close", i)
		}
	}
}

func TestCloseWriteAfterCloseDoesNotWritePlaintext(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c2.Close()

	var written atomic.Int32
	c := Client(&countingWriteConn{Conn: c1, writes: &written}, &Config{})
	c.vers = VersionTLS13
	c.isHandshakeComplete.Store(true)
	c.out.cipher = xorNonceAEADPool.Get().(*xorNonceAEAD)
	c.out.trafficSecret = make([]byte, 32)

	// Simulate Close arriving while an in-flight Write holds activeCall (+2),
	// so Close skips closeNotify and sets c.closed = true.
	c.activeCall.Add(2)
	_ = c.Close()
	c.activeCall.Add(-2)

	if err := c.CloseWrite(); err == nil {
		t.Fatal("CloseWrite after Close succeeded, want error")
	}
	if n := written.Load(); n != 0 {
		t.Fatalf("CloseWrite after Close wrote %d bytes, want 0", n)
	}
	if c.out.cipher != nil {
		t.Fatal("CloseWrite unlockWrite did not recycle c.out.cipher")
	}
}
