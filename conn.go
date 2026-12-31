// Copyright 2010 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

// TLS low level connection and record layer

package tls

import (
	"bytes"
	"context"
	"crypto/cipher"
	"crypto/subtle"
	"crypto/x509"
	"errors"
	"fmt"
	"hash"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	"github.com/refraction-networking/utls/cryptobyte"
	"golang.org/x/sys/cpu"
)

// A Conn represents a secured connection.
// It implements the net.Conn interface.
type Conn struct {
	// constant
	conn        net.Conn
	handshakeFn func(context.Context) error // (*Conn).clientHandshake or serverHandshake
	quic        *quicState                  // nil for non-QUIC connections

	// constant after handshake; protected by handshakeMutex
	handshakeMutex sync.Mutex
	handshakeErr   error   // error resulting from handshake
	config         *Config // configuration passed to constructor
	// handshakes counts the number of handshakes performed on the
	// connection so far. If renegotiation is disabled then this is either
	// zero or one.
	handshakes       int
	ocspResponse     []byte   // stapled OCSP response
	scts             [][]byte // signed certificate timestamps from server
	peerCertificates []*x509.Certificate
	// activeCertHandles batches the cache references to certificates in
	// peerCertificates; a single finalizer releases them all at once.
	activeCertHandles *certHandles
	// verifiedChains contains the certificate chains that we built, as
	// opposed to the ones presented by the server.
	verifiedChains [][]*x509.Certificate
	// serverName contains the server name indicated by the client, if any.
	serverName string
	// ekm is a closure for exporting keying material.
	ekm func(label string, context []byte, length int) ([]byte, error)
	// resumptionSecret is the resumption_master_secret for handling
	// or sending NewSessionTicket messages.
	resumptionSecret []byte
	// ticketKeys is the set of active session ticket keys for this
	// connection. The first one is used to encrypt new tickets and
	// all are tried to decrypt tickets.
	ticketKeys []ticketKey
	// closeNotifyErr is any error from sending the alertCloseNotify record.
	closeNotifyErr error
	// clientProtocol is the negotiated ALPN protocol.
	clientProtocol string

	// Packed read-mostly scalar/flag fields (16 bytes).
	vers        uint16  // TLS version
	cipherSuite uint16
	curveID     CurveID
	isClient    bool
	// isHandshakeComplete is true if the connection is currently transferring
	// application data (i.e. is not currently processing a handshake).
	// isHandshakeComplete is true implies handshakeErr == nil.
	isHandshakeComplete atomic.Bool
	haveVers            bool // version has been negotiated
	extMasterSecret     bool
	didResume           bool // whether this connection was a session resumption
	didHRR              bool // whether a HelloRetryRequest was sent/received
	// secureRenegotiation is true if the server echoed the secure
	// renegotiation extension. (This is meaningless as a server because
	// renegotiation is not supported in that case.)
	secureRenegotiation bool
	echAccepted         bool
	// clientFinishedIsFirst is true if the client sent the first Finished
	// message during the most recent handshake. This is recorded because
	// the first transmitted Finished message is the tls-unique
	// channel-binding value.
	clientFinishedIsFirst bool
	// closeNotifySent is true if the Conn attempted to send an
	// alertCloseNotify record.
	closeNotifySent bool

	// clientFinished and serverFinished contain the Finished message sent
	// by the client or server in the most recent handshake. This is
	// retained to support the renegotiation extension and tls-unique
	// channel-binding.
	clientFinished [12]byte
	serverFinished [12]byte

	utls utlsConnExtraFields // [UTLS] used for extensive things such as ALPS, PSK, etc

	// Read-side state (protected by in.Mutex unless noted).
	in        halfConn
	rawInput  BytesBuffer                                   // raw input, starting with a record header
	rawInputN interface{ ReadFromN(io.Reader, int) error }  // rawInput if it supports zero-copy reads
	input     bytes.Reader                                  // application data waiting to be read, from rawInput.Next
	hand      BytesBuffer                                   // handshake data waiting to be read

	// retryCount counts the number of consecutive non-advancing records
	// received by Conn.readRecord. That is, records that neither advance the
	// handshake, nor deliver application data. Protected by in.Mutex.
	retryCount int

	// buffersRecycled guards one-shot recycling of rawInput/hand on Close
	// and reader-handoff. Protected by in.Mutex.
	buffersRecycled bool

	// closed is set once by Close() (after closeNotify() and before
	// c.conn.Close() wakes blocked readers). unlockRead() checks closed
	// instead of activeCall so steady-state Read never bounces activeCall's
	// write-side cache line.
	closed atomic.Bool

	// Separate read-side hot fields from write-side hot fields so concurrent
	// full-duplex Read and Write goroutines do not false-share cache lines.
	_ cpu.CacheLinePad

	// Write-side state (protected by out.Mutex unless noted).
	out     halfConn
	sendBuf []byte // a buffer of records waiting to be sent

	// bytesSent counts the bytes of application data sent.
	// packetsSent counts packets.
	bytesSent   int64
	packetsSent int64

	// activeCall indicates whether Close has been call in the low bit.
	// the rest of the bits are the number of goroutines in Conn.Write.
	activeCall atomic.Int32
	buffering  bool // whether records are buffered in sendBuf

	tmp [16]byte
}

// NewTLSConn returns a *Conn with BytesBuffer fields initialized.
func NewTLSConn(conn net.Conn, config *Config, isClient bool) *Conn {
	return newTLSConn(conn, config, isClient, true)
}

func newTLSConn(conn net.Conn, config *Config, isClient, withRawInput bool) *Conn {
	c := &Conn{}
	initTLSConn(c, conn, config, isClient, withRawInput)
	return c
}

func initTLSConn(c *Conn, conn net.Conn, config *Config, isClient, withRawInput bool) {
	c.conn = conn
	c.config = config
	c.isClient = isClient
	c.hand = NewBytesBuffer()
	if withRawInput {
		c.rawInput = NewBytesBuffer()
		c.rawInputN, _ = c.rawInput.(interface{ ReadFromN(io.Reader, int) error })
	}
}

// Access to net.Conn methods.
// Cannot just embed net.Conn because that would
// export the struct field too.

// LocalAddr returns the local network address.
func (c *Conn) LocalAddr() net.Addr {
	return c.conn.LocalAddr()
}

// RemoteAddr returns the remote network address.
func (c *Conn) RemoteAddr() net.Addr {
	return c.conn.RemoteAddr()
}

// SetDeadline sets the read and write deadlines associated with the connection.
// A zero value for t means [Conn.Read] and [Conn.Write] will not time out.
// After a Write has timed out, the TLS state is corrupt and all future writes will return the same error.
func (c *Conn) SetDeadline(t time.Time) error {
	return c.conn.SetDeadline(t)
}

// SetReadDeadline sets the read deadline on the underlying connection.
// A zero value for t means [Conn.Read] will not time out.
func (c *Conn) SetReadDeadline(t time.Time) error {
	return c.conn.SetReadDeadline(t)
}

// SetWriteDeadline sets the write deadline on the underlying connection.
// A zero value for t means [Conn.Write] will not time out.
// After a [Conn.Write] has timed out, the TLS state is corrupt and all future writes will return the same error.
func (c *Conn) SetWriteDeadline(t time.Time) error {
	return c.conn.SetWriteDeadline(t)
}

// NetConn returns the underlying connection that is wrapped by c.
// Note that writing to or reading from this connection directly will corrupt the
// TLS session.
func (c *Conn) NetConn() net.Conn {
	return c.conn
}

// VisionReadBuffers exposes the post-handshake read state that XTLS Vision
// hands to its direct-copy transition: the pending application-data reader and
// the raw input buffer. It exists so Vision does not have to reproduce this
// struct's layout with unsafe field offsets, which broke when rawInput became
// an interface (pooled BytesBuffer) instead of a *bytes.Buffer: casting the
// address of an interface value to *bytes.Buffer reads the interface header as
// buffer fields and desynchronizes the Vision stream.
func (c *Conn) VisionReadBuffers() (*bytes.Reader, BytesBuffer) {
	return &c.input, c.rawInput
}

// DrainVisionReadBuffers safely drains buffered plaintext (c.input) and
// unconsumed raw input (c.rawInput) into b under c.in.Lock(), resetting both
// buffers and returning done=true once empty. Callers using this method never
// retain raw pointers into Conn across Conn.Close().
func (c *Conn) DrainVisionReadBuffers(b []byte) (n int, done bool, err error) {
	c.in.Lock()
	defer c.unlockRead()
	if c.closed.Load() {
		return 0, false, net.ErrClosed
	}
	if c.input.Len() > 0 {
		_n, rerr := c.input.Read(b)
		n += _n
		if rerr != nil && rerr != io.EOF {
			return n, false, rerr
		}
	}
	if c.input.Len() == 0 {
		c.input.Reset(nil)
		if c.rawInput != nil && c.rawInput.Len() > 0 && n < len(b) {
			_n, rerr := c.rawInput.Read(b[n:])
			n += _n
			if rerr != nil && rerr != io.EOF {
				return n, false, rerr
			}
		}
		if c.rawInput == nil || c.rawInput.Len() == 0 {
			if c.rawInput != nil {
				c.rawInput.Reset()
			}
			return n, true, nil
		}
	}
	return n, false, nil
}

// A halfConn represents one direction of the record layer
// connection, either sending or receiving.
type halfConn struct {
	sync.Mutex

	err           error               // first permanent error
	cipher        any                 // cipher algorithm
	mac           hash.Hash
	nextCipher    any                 // next encryption state
	nextMac       hash.Hash           // next MAC algorithm
	trafficSecret []byte              // current TLS 1.3 traffic secret
	level         QUICEncryptionLevel // current QUIC encryption level
	version       uint16              // protocol version
	seq           [8]byte             // 64-bit sequence number
	scratchBuf    [13]byte            // to avoid allocs; interface method args escape
}

type permanentError struct {
	err net.Error
}

func (e *permanentError) Error() string   { return e.err.Error() }
func (e *permanentError) Unwrap() error   { return e.err }
func (e *permanentError) Timeout() bool   { return e.err.Timeout() }
func (e *permanentError) Temporary() bool { return false }

func (hc *halfConn) setErrorLocked(err error) error {
	if e, ok := err.(net.Error); ok {
		hc.err = &permanentError{err: e}
	} else {
		hc.err = err
	}
	return hc.err
}

// prepareCipherSpec sets the encryption and MAC states
// that a subsequent changeCipherSpec will use.
func (hc *halfConn) prepareCipherSpec(version uint16, cipher any, mac hash.Hash) {
	hc.version = version
	hc.nextCipher = cipher
	hc.nextMac = mac
}

// changeCipherSpec changes the encryption and MAC states
// to the ones previously passed to prepareCipherSpec.
func (hc *halfConn) changeCipherSpec() error {
	if hc.nextCipher == nil || hc.version == VersionTLS13 {
		return alertInternalError
	}
	hc.cipher = hc.nextCipher
	hc.mac = hc.nextMac
	hc.nextCipher = nil
	hc.nextMac = nil
	for i := range hc.seq {
		hc.seq[i] = 0
	}
	return nil
}

func (hc *halfConn) recycleCipherLocked() {
	if x, ok := hc.cipher.(*xorNonceAEAD); ok {
		x.aead = nil
		clear(x.nonceMask[:])
		clear(x.nonceBuf[:])
		xorNonceAEADPool.Put(x)
	}
	hc.cipher = nil
	if hc.trafficSecret != nil {
		clear(hc.trafficSecret)
		hc.trafficSecret = nil
	}
}

func (hc *halfConn) setTrafficSecret(suite *cipherSuiteTLS13, level QUICEncryptionLevel, secret []byte, createCipher bool) {
	if createCipher {
		// Recycle the old AEAD wrapper and wipe the superseded traffic secret.
		// For QUIC (createCipher == false), pending QUICEvent entries may still
		// alias the previous trafficSecret until NextEvent consumes them.
		hc.recycleCipherLocked()
	}
	hc.trafficSecret = secret
	hc.level = level
	if createCipher {
		hc.cipher = suite.newAEAD(secret)
	} else {
		hc.cipher = nil
	}
	for i := range hc.seq {
		hc.seq[i] = 0
	}
}

// setTrafficSecret updates hc's traffic secret and, for non-QUIC connections,
// derives the TLS record-layer AEAD. QUIC handles packet protection itself so
// record-layer AEADs are never used and skipped.
func (c *Conn) setTrafficSecret(hc *halfConn, suite *cipherSuiteTLS13, level QUICEncryptionLevel, secret []byte) {
	hc.setTrafficSecret(suite, level, secret, c.quic == nil)
}

// incSeq increments the sequence number.
func (hc *halfConn) incSeq() {
	for i := 7; i >= 0; i-- {
		hc.seq[i]++
		if hc.seq[i] != 0 {
			return
		}
	}

	// Not allowed to let sequence number wrap.
	// Instead, must renegotiate before it does.
	// Not likely enough to bother.
	panic("TLS: sequence number wraparound")
}

// explicitNonceLen returns the number of bytes of explicit nonce or IV included
// in each record. Explicit nonces are present only in CBC modes after TLS 1.0
// and in certain AEAD modes in TLS 1.2.
func (hc *halfConn) explicitNonceLen() int {
	if hc.cipher == nil {
		return 0
	}

	switch c := hc.cipher.(type) {
	case cipher.Stream:
		return 0
	case aead:
		return c.explicitNonceLen()
	case cbcMode:
		// TLS 1.1 introduced a per-record explicit IV to fix the BEAST attack.
		if hc.version >= VersionTLS11 {
			return c.BlockSize()
		}
		return 0
	default:
		panic("unknown cipher type")
	}
}

// extractPadding returns, in constant time, the length of the padding to remove
// from the end of payload. It also returns a byte which is equal to 255 if the
// padding was valid and 0 otherwise. See RFC 2246, Section 6.2.3.2.
func extractPadding(payload []byte) (toRemove int, good byte) {
	if len(payload) < 1 {
		return 0, 0
	}

	paddingLen := payload[len(payload)-1]
	t := uint(len(payload)-1) - uint(paddingLen)
	// if len(payload) >= (paddingLen - 1) then the MSB of t is zero
	good = byte(int32(^t) >> 31)

	// The maximum possible padding length plus the actual length field
	toCheck := 256
	// The length of the padded data is public, so we can use an if here
	if toCheck > len(payload) {
		toCheck = len(payload)
	}

	for i := 0; i < toCheck; i++ {
		t := uint(paddingLen) - uint(i)
		// if i <= paddingLen then the MSB of t is zero
		mask := byte(int32(^t) >> 31)
		b := payload[len(payload)-1-i]
		good &^= mask&paddingLen ^ mask&b
	}

	// We AND together the bits of good and replicate the result across
	// all the bits.
	good &= good << 4
	good &= good << 2
	good &= good << 1
	good = uint8(int8(good) >> 7)

	// Zero the padding length on error. This ensures any unchecked bytes
	// are included in the MAC. Otherwise, an attacker that could
	// distinguish MAC failures from padding failures could mount an attack
	// similar to POODLE in SSL 3.0: given a good ciphertext that uses a
	// full block's worth of padding, replace the final block with another
	// block. If the MAC check passed but the padding check failed, the
	// last byte of that block decrypted to the block size.
	//
	// See also macAndPaddingGood logic below.
	paddingLen &= good

	toRemove = int(paddingLen) + 1
	return
}

func roundUp(a, b int) int {
	return a + (b-a%b)%b
}

// cbcMode is an interface for block ciphers using cipher block chaining.
type cbcMode interface {
	cipher.BlockMode
	SetIV([]byte)
}

func slicesOverlap(a, b []byte) bool {
	if len(a) == 0 || len(b) == 0 {
		return false
	}
	aStart := uintptr(unsafe.Pointer(unsafe.SliceData(a)))
	aEnd := aStart + uintptr(len(a))
	bStart := uintptr(unsafe.Pointer(unsafe.SliceData(b)))
	bEnd := bStart + uintptr(len(b))
	return aStart < bEnd && bStart < aEnd
}

// decrypt authenticates and decrypts the record if protection is active at
// this stage. The returned plaintext might overlap with the input.
func (hc *halfConn) decrypt(record []byte) ([]byte, recordType, error) {
	plaintext, typ, _, err := hc.decryptInto(record, nil)
	return plaintext, typ, err
}

// decryptInto is like decrypt, but when dst is non-empty and large enough for
// the maximum plaintext size (and does not overlap record), AEAD records of
// type recordTypeApplicationData are decrypted directly into dst to avoid a
// second copy into the caller's Read buffer. usedDst reports whether the
// returned plaintext resides in dst.
func (hc *halfConn) decryptInto(record, dst []byte) ([]byte, recordType, bool, error) {
	var plaintext []byte
	var usedDst bool
	var ptMaxLen int
	typ := recordType(record[0])
	payload := record[recordHeaderLen:]

	// In TLS 1.3, change_cipher_spec messages are to be ignored without being
	// decrypted. See RFC 8446, Appendix D.4.
	if hc.version == VersionTLS13 && typ == recordTypeChangeCipherSpec {
		return payload, typ, false, nil
	}

	paddingGood := byte(255)
	paddingLen := 0

	if hc.cipher != nil {
		switch c := hc.cipher.(type) {
		case *xorNonceAEAD:
			// TLS 1.3 (all AEADs) and TLS 1.2 ChaCha20-Poly1305: explicitNonceLen == 0.
			var additionalData []byte
			if hc.version == VersionTLS13 {
				additionalData = record[:recordHeaderLen]
			} else {
				additionalData = append(hc.scratchBuf[:0], hc.seq[:]...)
				additionalData = append(additionalData, record[:3]...)
				n := len(payload) - c.Overhead()
				additionalData = append(additionalData, byte(n>>8), byte(n))
			}

			out := payload[:0]
			if typ == recordTypeApplicationData && len(dst) > 0 {
				if maxPT := len(payload) - c.Overhead(); maxPT >= 0 && len(dst) >= maxPT && !slicesOverlap(dst[:maxPT], record) {
					out = dst[:0]
					usedDst = true
					ptMaxLen = maxPT
				}
			}
			var err error
			plaintext, err = c.Open(out, hc.seq[:], payload, additionalData)
			if err != nil {
				if usedDst {
					clear(dst[:ptMaxLen])
				}
				return nil, 0, false, alertBadRecordMAC
			}
		case *prefixNonceAEAD:
			// TLS 1.2 AES-GCM: explicitNonceLen == 8 (never used in TLS 1.3).
			const explicitNonceLen = aeadNonceLength - noncePrefixLength
			if len(payload) < explicitNonceLen {
				return nil, 0, false, alertBadRecordMAC
			}
			nonce := payload[:explicitNonceLen]
			payload = payload[explicitNonceLen:]

			additionalData := append(hc.scratchBuf[:0], hc.seq[:]...)
			additionalData = append(additionalData, record[:3]...)
			n := len(payload) - c.Overhead()
			additionalData = append(additionalData, byte(n>>8), byte(n))

			out := payload[:0]
			if typ == recordTypeApplicationData && len(dst) > 0 {
				if maxPT := n; maxPT >= 0 && len(dst) >= maxPT && !slicesOverlap(dst[:maxPT], record) {
					out = dst[:0]
					usedDst = true
					ptMaxLen = maxPT
				}
			}
			var err error
			plaintext, err = c.Open(out, nonce, payload, additionalData)
			if err != nil {
				if usedDst {
					clear(dst[:ptMaxLen])
				}
				return nil, 0, false, alertBadRecordMAC
			}
		case cipher.Stream:
			c.XORKeyStream(payload, payload)
		case cbcMode:
			blockSize := c.BlockSize()
			var explicitNonceLen int
			if hc.version >= VersionTLS11 {
				explicitNonceLen = blockSize
			}
			minPayload := explicitNonceLen + roundUp(hc.mac.Size()+1, blockSize)
			if len(payload)%blockSize != 0 || len(payload) < minPayload {
				return nil, 0, false, alertBadRecordMAC
			}

			if explicitNonceLen > 0 {
				c.SetIV(payload[:explicitNonceLen])
				payload = payload[explicitNonceLen:]
			}
			c.CryptBlocks(payload, payload)

			// In a limited attempt to protect against CBC padding oracles like
			// Lucky13, the data past paddingLen (which is secret) is passed to
			// the MAC function as extra data, to be fed into the HMAC after
			// computing the digest. This makes the MAC roughly constant time as
			// long as the digest computation is constant time and does not
			// affect the subsequent write, modulo cache effects.
			paddingLen, paddingGood = extractPadding(payload)
		default:
			panic("unknown cipher type")
		}

		if hc.version == VersionTLS13 {
			if typ != recordTypeApplicationData {
				if usedDst {
					clear(dst[:ptMaxLen])
				}
				return nil, 0, false, alertUnexpectedMessage
			}
			if len(plaintext) > maxPlaintext+1 {
				if usedDst {
					clear(dst[:ptMaxLen])
				}
				return nil, 0, false, alertRecordOverflow
			}
			if len(plaintext) == 0 {
				if usedDst {
					clear(dst[:ptMaxLen])
				}
				return nil, 0, false, alertUnexpectedMessage
			}
			// Remove padding and find the ContentType scanning from the end.
			for i := len(plaintext) - 1; i >= 0; i-- {
				if plaintext[i] != 0 {
					typ = recordType(plaintext[i])
					plaintext = plaintext[:i]
					break
				}
				if i == 0 {
					if usedDst {
						clear(dst[:ptMaxLen])
					}
					return nil, 0, false, alertUnexpectedMessage
				}
			}
			// Never expose TLS 1.3 non-application-data inner records (e.g.,
			// NewSessionTicket or alerts) in the caller's Read buffer.
			if usedDst && typ != recordTypeApplicationData {
				copy(payload, plaintext)
				clear(dst[:ptMaxLen])
				plaintext = payload[:len(plaintext)]
				usedDst = false
			}
		}
	} else {
		plaintext = payload
	}

	if hc.mac != nil {
		macSize := hc.mac.Size()
		if len(payload) < macSize {
			return nil, 0, false, alertBadRecordMAC
		}

		n := len(payload) - macSize - paddingLen
		n = subtle.ConstantTimeSelect(int(uint32(n)>>31), 0, n) // if n < 0 { n = 0 }
		record[3] = byte(n >> 8)
		record[4] = byte(n)
		remoteMAC := payload[n : n+macSize]
		localMAC := tls10MAC(hc.mac, hc.scratchBuf[:0], hc.seq[:], record[:recordHeaderLen], payload[:n], payload[n+macSize:])

		// This is equivalent to checking the MACs and paddingGood
		// separately, but in constant-time to prevent distinguishing
		// padding failures from MAC failures. Depending on what value
		// of paddingLen was returned on bad padding, distinguishing
		// bad MAC from bad padding can lead to an attack.
		//
		// See also the logic at the end of extractPadding.
		macAndPaddingGood := subtle.ConstantTimeCompare(localMAC, remoteMAC) & int(paddingGood)
		if macAndPaddingGood != 1 {
			return nil, 0, false, alertBadRecordMAC
		}

		plaintext = payload[:n]
	}

	hc.incSeq()
	return plaintext, typ, usedDst, nil
}

// sliceForAppend extends the input slice by n bytes. head is the full extended
// slice, while tail is the appended part. If the original slice has sufficient
// capacity no allocation is performed.
func sliceForAppend(in []byte, n int) (head, tail []byte) {
	if total := len(in) + n; cap(in) >= total {
		head = in[:total]
	} else {
		head = make([]byte, total)
		copy(head, in)
	}
	tail = head[len(in):]
	return
}

// encrypt encrypts payload, adding the appropriate nonce and/or MAC, and
// appends it to record, which must already contain the record header.
func (hc *halfConn) encrypt(record, payload []byte, rand io.Reader) ([]byte, error) {
	if hc.cipher == nil {
		return append(record, payload...), nil
	}

	var dst []byte
	switch c := hc.cipher.(type) {
	case *xorNonceAEAD:
		// TLS 1.3 (all AEADs) and TLS 1.2 ChaCha20-Poly1305: explicitNonceLen == 0.
		if hc.version == VersionTLS13 {
			record = append(record, payload...)

			// Encrypt the actual ContentType and replace the plaintext one.
			record = append(record, record[0])
			record[0] = byte(recordTypeApplicationData)

			n := len(payload) + 1 + c.Overhead()
			record[3] = byte(n >> 8)
			record[4] = byte(n)

			record = c.Seal(record[:recordHeaderLen],
				hc.seq[:], record[recordHeaderLen:], record[:recordHeaderLen])
		} else {
			additionalData := append(hc.scratchBuf[:0], hc.seq[:]...)
			additionalData = append(additionalData, record[:recordHeaderLen]...)
			record = c.Seal(record, hc.seq[:], payload, additionalData)
		}
	case *prefixNonceAEAD:
		// TLS 1.2 AES-GCM: explicitNonceLen == 8; reuse seq as explicit nonce (never used in TLS 1.3).
		const explicitNonceLen = aeadNonceLength - noncePrefixLength
		var explicitNonce []byte
		record, explicitNonce = sliceForAppend(record, explicitNonceLen)
		copy(explicitNonce, hc.seq[:])

		additionalData := append(hc.scratchBuf[:0], hc.seq[:]...)
		additionalData = append(additionalData, record[:recordHeaderLen]...)
		record = c.Seal(record, explicitNonce, payload, additionalData)
	case cipher.Stream:
		mac := tls10MAC(hc.mac, hc.scratchBuf[:0], hc.seq[:], record[:recordHeaderLen], payload, nil)
		record, dst = sliceForAppend(record, len(payload)+len(mac))
		c.XORKeyStream(dst[:len(payload)], payload)
		c.XORKeyStream(dst[len(payload):], mac)
	case cbcMode:
		blockSize := c.BlockSize()
		var explicitNonce []byte
		if hc.version >= VersionTLS11 {
			record, explicitNonce = sliceForAppend(record, blockSize)
			if _, err := io.ReadFull(rand, explicitNonce); err != nil {
				return nil, err
			}
		}
		mac := tls10MAC(hc.mac, hc.scratchBuf[:0], hc.seq[:], record[:recordHeaderLen], payload, nil)
		plaintextLen := len(payload) + len(mac)
		paddingLen := blockSize - plaintextLen%blockSize
		record, dst = sliceForAppend(record, plaintextLen+paddingLen)
		copy(dst, payload)
		copy(dst[len(payload):], mac)
		for i := plaintextLen; i < len(dst); i++ {
			dst[i] = byte(paddingLen - 1)
		}
		if len(explicitNonce) > 0 {
			c.SetIV(explicitNonce)
		}
		c.CryptBlocks(dst, dst)
	default:
		panic("unknown cipher type")
	}

	// Update length to include nonce, MAC and any block padding needed.
	n := len(record) - recordHeaderLen
	record[3] = byte(n >> 8)
	record[4] = byte(n)
	hc.incSeq()

	return record, nil
}

// RecordHeaderError is returned when a TLS record header is invalid.
type RecordHeaderError struct {
	// Msg contains a human readable string that describes the error.
	Msg string
	// RecordHeader contains the five bytes of TLS record header that
	// triggered the error.
	RecordHeader [5]byte
	// Conn provides the underlying net.Conn in the case that a client
	// sent an initial handshake that didn't look like TLS.
	// It is nil if there's already been a handshake or a TLS alert has
	// been written to the connection.
	Conn net.Conn
}

func (e RecordHeaderError) Error() string { return "tls: " + e.Msg }

func (c *Conn) newRecordHeaderError(conn net.Conn, msg string) (err RecordHeaderError) {
	err.Msg = msg
	err.Conn = conn
	copy(err.RecordHeader[:], c.rawInput.Bytes())
	return err
}

func (c *Conn) readRecord() error {
	_, err := c.readRecordOrCCSInto(false, nil)
	return err
}

func (c *Conn) readRecordInto(dst []byte) (int, error) {
	return c.readRecordOrCCSInto(false, dst)
}

func (c *Conn) readChangeCipherSpec() error {
	_, err := c.readRecordOrCCSInto(true, nil)
	return err
}

// readRecordOrCCSInto reads one or more TLS records from the connection and
// updates the record layer state. When dst is non-empty and a complete
// application_data record decrypts directly into dst, it returns (len, nil)
// without populating c.input.
func (c *Conn) readRecordOrCCSInto(expectChangeCipherSpec bool, dst []byte) (int, error) {
	if c.in.err != nil {
		return 0, c.in.err
	}
	handshakeComplete := c.isHandshakeComplete.Load()

	// This function modifies c.rawInput, which owns the c.input memory.
	if c.input.Len() != 0 {
		return 0, c.in.setErrorLocked(errors.New("tls: internal error: attempted to read record with pending application data"))
	}
	c.input.Reset(nil)

	if c.quic != nil {
		return 0, c.in.setErrorLocked(errors.New("tls: internal error: attempted to read record with QUIC transport"))
	}

	hdrMinCap := 1536
	if !handshakeComplete && c.isClient {
		hdrMinCap = 4096
	}
	// Read header, payload.
	if err := c.readFromUntilMinCap(c.conn, recordHeaderLen, hdrMinCap); err != nil {
		// RFC 8446, Section 6.1 suggests that EOF without an alertCloseNotify
		// is an error, but popular web sites seem to do this, so we accept it
		// if and only if at the record boundary.
		if err == io.ErrUnexpectedEOF && c.rawInput.Len() == 0 {
			err = io.EOF
		}
		if e, ok := err.(net.Error); !ok || !e.Temporary() {
			c.in.setErrorLocked(err)
		}
		return 0, err
	}
	hdr := c.rawInput.Bytes()[:recordHeaderLen]
	typ := recordType(hdr[0])

	// No valid TLS record has a type of 0x80, however SSLv2 handshakes
	// start with a uint16 length where the MSB is set and the first record
	// is always < 256 bytes long. Therefore typ == 0x80 strongly suggests
	// an SSLv2 client.
	if !handshakeComplete && typ == 0x80 {
		c.sendAlert(alertProtocolVersion)
		return 0, c.in.setErrorLocked(c.newRecordHeaderError(nil, "unsupported SSLv2 handshake received"))
	}

	vers := uint16(hdr[1])<<8 | uint16(hdr[2])
	expectedVers := c.vers
	if expectedVers == VersionTLS13 {
		// All TLS 1.3 records are expected to have 0x0303 (1.2) after
		// the initial hello (RFC 8446 Section 5.1).
		expectedVers = VersionTLS12
	}
	n := int(hdr[3])<<8 | int(hdr[4])
	if c.haveVers && vers != expectedVers {
		c.sendAlert(alertProtocolVersion)
		msg := fmt.Sprintf("received record with version %x when expecting version %x", vers, expectedVers)
		return 0, c.in.setErrorLocked(c.newRecordHeaderError(nil, msg))
	}
	if !c.haveVers {
		// First message, be extra suspicious: this might not be a TLS
		// client. Bail out before reading a full 'body', if possible.
		// The current max version is 3.3 so if the version is >= 16.0,
		// it's probably not real.
		if (typ != recordTypeAlert && typ != recordTypeHandshake) || vers >= 0x1000 {
			return 0, c.in.setErrorLocked(c.newRecordHeaderError(c.conn, "first record does not look like a TLS handshake"))
		}
	}
	if c.vers == VersionTLS13 && n > maxCiphertextTLS13 || n > maxCiphertext {
		c.sendAlert(alertRecordOverflow)
		msg := fmt.Sprintf("oversized record received with length %d", n)
		return 0, c.in.setErrorLocked(c.newRecordHeaderError(nil, msg))
	}
	if err := c.readFromUntilMinCap(c.conn, recordHeaderLen+n, 0); err != nil {
		if e, ok := err.(net.Error); !ok || !e.Temporary() {
			c.in.setErrorLocked(err)
		}
		return 0, err
	}

	// Process message.
	record := c.rawInput.Next(recordHeaderLen + n)
	var directDst []byte
	if handshakeComplete && !expectChangeCipherSpec {
		directDst = dst
	}
	data, typ, usedDst, err := c.in.decryptInto(record, directDst)
	if err != nil {
		return 0, c.in.setErrorLocked(c.sendAlert(err.(alert)))
	}
	if len(data) > maxPlaintext {
		if usedDst {
			clear(data)
		}
		return 0, c.in.setErrorLocked(c.sendAlert(alertRecordOverflow))
	}

	// Application Data messages are always protected.
	if c.in.cipher == nil && typ == recordTypeApplicationData {
		if usedDst {
			clear(data)
		}
		return 0, c.in.setErrorLocked(c.sendAlert(alertUnexpectedMessage))
	}

	if typ != recordTypeAlert && typ != recordTypeChangeCipherSpec && len(data) > 0 {
		// This is a state-advancing message: reset the retry count.
		if c.retryCount != 0 {
			c.retryCount = 0
		}
	}

	// Handshake messages MUST NOT be interleaved with other record types in TLS 1.3.
	if c.vers == VersionTLS13 && typ != recordTypeHandshake && c.hand.Len() > 0 {
		if usedDst {
			clear(data)
		}
		return 0, c.in.setErrorLocked(c.sendAlert(alertUnexpectedMessage))
	}

	switch typ {
	default:
		if usedDst {
			clear(data)
		}
		return 0, c.in.setErrorLocked(c.sendAlert(alertUnexpectedMessage))

	case recordTypeAlert:
		if c.quic != nil {
			return 0, c.in.setErrorLocked(c.sendAlert(alertUnexpectedMessage))
		}
		if len(data) != 2 {
			return 0, c.in.setErrorLocked(c.sendAlert(alertUnexpectedMessage))
		}
		if alert(data[1]) == alertCloseNotify {
			return 0, c.in.setErrorLocked(io.EOF)
		}
		if c.vers == VersionTLS13 {
			return 0, c.in.setErrorLocked(&net.OpError{Op: "remote error", Err: alert(data[1])})
		}
		switch data[0] {
		case alertLevelWarning:
			// Drop the record on the floor and retry.
			return c.retryReadRecordInto(expectChangeCipherSpec, dst)
		case alertLevelError:
			return 0, c.in.setErrorLocked(&net.OpError{Op: "remote error", Err: alert(data[1])})
		default:
			return 0, c.in.setErrorLocked(c.sendAlert(alertUnexpectedMessage))
		}

	case recordTypeChangeCipherSpec:
		if len(data) != 1 || data[0] != 1 {
			return 0, c.in.setErrorLocked(c.sendAlert(alertDecodeError))
		}
		// Handshake messages are not allowed to fragment across the CCS.
		if c.hand.Len() > 0 {
			return 0, c.in.setErrorLocked(c.sendAlert(alertUnexpectedMessage))
		}
		// In TLS 1.3, change_cipher_spec records are ignored until the
		// Finished. See RFC 8446, Appendix D.4. Note that according to Section
		// 5, a server can send a ChangeCipherSpec before its ServerHello, when
		// c.vers is still unset. That's not useful though and suspicious if the
		// server then selects a lower protocol version, so don't allow that.
		if c.vers == VersionTLS13 && !handshakeComplete {
			return c.retryReadRecordInto(expectChangeCipherSpec, dst)
		}
		if !expectChangeCipherSpec {
			return 0, c.in.setErrorLocked(c.sendAlert(alertUnexpectedMessage))
		}
		if err := c.in.changeCipherSpec(); err != nil {
			return 0, c.in.setErrorLocked(c.sendAlert(err.(alert)))
		}

	case recordTypeApplicationData:
		if !handshakeComplete || expectChangeCipherSpec {
			if usedDst {
				clear(data)
			}
			return 0, c.in.setErrorLocked(c.sendAlert(alertUnexpectedMessage))
		}
		// Some OpenSSL servers send empty records in order to randomize the
		// CBC IV. Ignore a limited number of empty records.
		if len(data) == 0 {
			return c.retryReadRecordInto(expectChangeCipherSpec, dst)
		}
		if usedDst {
			return len(data), nil
		}
		// Note that data is owned by c.rawInput, following the Next call above,
		// to avoid copying the plaintext. This is safe because c.rawInput is
		// not read from or written to until c.input is drained.
		c.input.Reset(data)

	case recordTypeHandshake:
		if len(data) == 0 || expectChangeCipherSpec {
			return 0, c.in.setErrorLocked(c.sendAlert(alertUnexpectedMessage))
		}
		c.hand.Write(data)
	}

	return 0, nil
}

// retryReadRecordInto recurs into readRecordOrCCSInto to drop a non-advancing record, like
// a warning alert, empty application_data, or a change_cipher_spec in TLS 1.3.
func (c *Conn) retryReadRecordInto(expectChangeCipherSpec bool, dst []byte) (int, error) {
	c.retryCount++
	if c.retryCount > maxUselessRecords {
		c.sendAlert(alertUnexpectedMessage)
		return 0, c.in.setErrorLocked(errors.New("tls: too many ignored records"))
	}
	return c.readRecordOrCCSInto(expectChangeCipherSpec, dst)
}

// readFromUntil reads from r into c.rawInput until c.rawInput contains
// at least n bytes or else returns an error.
func (c *Conn) readFromUntil(r io.Reader, n int) error {
	return c.readFromUntilMinCap(r, n, 0)
}

// readFromUntilMinCap is like readFromUntil, sizing initial allocations to at
// least minCap bytes when growing an empty/undersized buffer.
func (c *Conn) readFromUntilMinCap(r io.Reader, n, minCap int) error {
	if c.rawInput.Len() >= n {
		return nil
	}
	if c.buffersRecycled {
		c.buffersRecycled = false
	}
	// Fast path: read directly into rawInput's backing array, no temp buffer.
	if c.rawInputN != nil {
		if minCap > n && c.rawInput.Len() < minCap {
			c.rawInput.Grow(minCap - c.rawInput.Len())
		}
		if err := c.rawInputN.ReadFromN(r, n); err != nil {
			if err == io.EOF {
				return io.ErrUnexpectedEOF
			}
			return err
		}
		return nil
	}

	needs := n - c.rawInput.Len()
	// There might be extra input waiting on the wire. Make a best effort
	// attempt to fetch it so that it can be used in (*Conn).Read to
	// "predict" closeNotify alerts.
	growBy := max(needs+bytes.MinRead, minCap-c.rawInput.Len())
	c.rawInput.Grow(growBy)

	remaining := int64(needs)
	buf := getBuf(min(growBy, recordHeaderLen+maxCiphertextTLS13))
	defer putBuf(buf)
	for {
		nn, err := r.Read(buf)
		if nn > 0 {
			c.rawInput.Write(buf[:nn])
			remaining -= int64(nn)
		}
		if remaining <= 0 {
			return nil
		}
		if err != nil {
			if err == io.EOF {
				return io.ErrUnexpectedEOF
			}
			return err
		}
	}
}

// sendAlertLocked sends a TLS alert message.
func (c *Conn) sendAlertLocked(err alert) error {
	if c.quic != nil {
		return c.out.setErrorLocked(&net.OpError{Op: "local error", Err: err})
	}
	if c.closed.Load() && c.out.cipher == nil {
		if c.out.err != nil {
			return c.out.err
		}
		return net.ErrClosed
	}

	switch err {
	case alertNoRenegotiation, alertCloseNotify:
		c.tmp[0] = alertLevelWarning
	default:
		c.tmp[0] = alertLevelError
	}
	c.tmp[1] = byte(err)

	_, writeErr := c.writeRecordLocked(recordTypeAlert, c.tmp[0:2])
	if err == alertCloseNotify {
		// closeNotify is a special case in that it isn't an error.
		return writeErr
	}

	return c.out.setErrorLocked(&net.OpError{Op: "local error", Err: err})
}

// sendAlert sends a TLS alert message.
func (c *Conn) sendAlert(err alert) error {
	c.out.Lock()
	defer c.out.Unlock()
	return c.sendAlertLocked(err)
}

const (
	// tcpMSSEstimate is a conservative estimate of the TCP maximum segment
	// size (MSS). A constant is used, rather than querying the kernel for
	// the actual MSS, to avoid complexity. The value here is the IPv6
	// minimum MTU (1280 bytes) minus the overhead of an IPv6 header (40
	// bytes) and a TCP header with timestamps (32 bytes).
	tcpMSSEstimate = 1208

	// recordSizeBoostThreshold is the number of bytes of application data
	// sent after which the TLS record size will be increased to the
	// maximum.
	recordSizeBoostThreshold = 128 * 1024
)

// maxPayloadSizeForWrite returns the maximum TLS payload size to use for the
// next application data record. There is the following trade-off:
//
//   - For latency-sensitive applications, such as web browsing, each TLS
//     record should fit in one TCP segment.
//   - For throughput-sensitive applications, such as large file transfers,
//     larger TLS records better amortize framing and encryption overheads.
//
// A simple heuristic that works well in practice is to use small records for
// the first 1MB of data, then use larger records for subsequent data, and
// reset back to smaller records after the connection becomes idle. See "High
// Performance Web Networking", Chapter 4, or:
// https://www.igvita.com/2013/10/24/optimizing-tls-record-size-and-buffering-latency/
//
// In the interests of simplicity and determinism, this code does not attempt
// to reset the record size once the connection is idle, however.
func (c *Conn) maxPayloadSizeForWrite(typ recordType) int {
	if c.config.DynamicRecordSizingDisabled || typ != recordTypeApplicationData {
		return maxPlaintext
	}

	if c.bytesSent >= recordSizeBoostThreshold {
		return maxPlaintext
	}

	// Subtract TLS overheads to get the maximum payload size.
	payloadBytes := tcpMSSEstimate - recordHeaderLen - c.out.explicitNonceLen()
	if c.out.cipher != nil {
		switch ciph := c.out.cipher.(type) {
		case cipher.Stream:
			payloadBytes -= c.out.mac.Size()
		case cipher.AEAD:
			payloadBytes -= ciph.Overhead()
		case cbcMode:
			blockSize := ciph.BlockSize()
			// The payload must fit in a multiple of blockSize, with
			// room for at least one padding byte.
			payloadBytes = (payloadBytes & ^(blockSize - 1)) - 1
			// The MAC is appended before padding so affects the
			// payload size directly.
			payloadBytes -= c.out.mac.Size()
		default:
			panic("unknown cipher type")
		}
	}
	if c.vers == VersionTLS13 {
		payloadBytes-- // encrypted ContentType
	}

	// Allow packet growth in arithmetic progression up to max.
	pkt := c.packetsSent
	c.packetsSent++
	if pkt > 1000 {
		return maxPlaintext // avoid overflow in multiply below
	}

	n := payloadBytes * int(pkt+1)
	if n > maxPlaintext {
		n = maxPlaintext
	}
	return n
}

func (c *Conn) write(data []byte) (int, error) {
	if c.buffering {
		if c.sendBuf == nil {
			c.sendBuf = getBuf(max(len(data), 4096))[:0]
		} else if len(c.sendBuf)+len(data) > cap(c.sendBuf) {
			next := getBuf(max(cap(c.sendBuf)*2, len(c.sendBuf)+len(data)))[:0]
			next = append(next, c.sendBuf...)
			putBuf(c.sendBuf)
			c.sendBuf = next
		}
		c.sendBuf = append(c.sendBuf, data...)
		return len(data), nil
	}

	n, err := c.conn.Write(data)
	c.bytesSent += int64(n)
	return n, err
}

func (c *Conn) setBuffering(b bool) {
	c.out.Lock()
	c.buffering = b
	c.out.Unlock()
}

func (c *Conn) flush() (int, error) {
	c.out.Lock()
	defer c.out.Unlock()
	return c.flushLocked()
}

func (c *Conn) flushLocked() (int, error) {
	if len(c.sendBuf) == 0 {
		if c.sendBuf != nil {
			putBuf(c.sendBuf)
			c.sendBuf = nil
		}
		c.buffering = false
		return 0, nil
	}

	n, err := c.conn.Write(c.sendBuf)
	c.bytesSent += int64(n)
	putBuf(c.sendBuf)
	c.sendBuf = nil
	c.buffering = false
	return n, err
}

// writeRecordLocked writes a TLS record with the given type and payload to the
// connection and updates the record layer state.
func (c *Conn) writeRecordLocked(typ recordType, data []byte) (int, error) {
	if c.quic != nil {
		if typ != recordTypeHandshake {
			return 0, errors.New("tls: internal error: sending non-handshake message to QUIC transport")
		}
		c.quicWriteCryptoData(c.out.level, data)
		if !c.buffering {
			if _, err := c.flushLocked(); err != nil {
				return 0, err
			}
		}
		return len(data), nil
	}

	var outScratch []byte
	if len(data) > 0 {
		overhead := 256
		switch cipher := c.out.cipher.(type) {
		case nil:
			overhead = 0
		case *xorNonceAEAD:
			// TLS 1.3 adds 1B inner content type + AEAD tag; TLS 1.2 ChaCha20 adds tag.
			overhead = 1 + cipher.Overhead()
		case *prefixNonceAEAD:
			// TLS 1.2 AES-GCM adds 8B explicit nonce + AEAD tag.
			overhead = (aeadNonceLength - noncePrefixLength) + cipher.Overhead()
		}
		outScratch = getBuf(recordHeaderLen + min(len(data), maxPlaintext) + overhead)
		defer putBuf(outScratch)
	}

	var n int
	for len(data) > 0 {
		m := len(data)
		if maxPayload := c.maxPayloadSizeForWrite(typ); m > maxPayload {
			m = maxPayload
		}

		outBuf := outScratch[:recordHeaderLen]
		outBuf[0] = byte(typ)
		vers := c.vers
		if vers == 0 {
			// Some TLS servers fail if the record version is
			// greater than TLS 1.0 for the initial ClientHello.
			vers = VersionTLS10
		} else if vers == VersionTLS13 {
			// TLS 1.3 froze the record layer version to 1.2.
			// See RFC 8446, Section 5.1.
			vers = VersionTLS12
		}
		outBuf[1] = byte(vers >> 8)
		outBuf[2] = byte(vers)
		outBuf[3] = byte(m >> 8)
		outBuf[4] = byte(m)

		var err error
		outBuf, err = c.out.encrypt(outBuf, data[:m], c.config.rand())
		if err != nil {
			return n, err
		}
		if _, err := c.write(outBuf); err != nil {
			return n, err
		}
		n += m
		data = data[m:]
	}

	if typ == recordTypeChangeCipherSpec && c.vers != VersionTLS13 {
		if err := c.out.changeCipherSpec(); err != nil {
			return n, c.sendAlertLocked(err.(alert))
		}
	}

	return n, nil
}

var (
	ccsPayloadBytes      = [1]byte{1}
	endOfEarlyDataBytes  = [4]byte{typeEndOfEarlyData}
	serverHelloDoneBytes = [4]byte{typeServerHelloDone}
	keyUpdateBytes       = [2][5]byte{
		{typeKeyUpdate, 0, 0, 1, 0},
		{typeKeyUpdate, 0, 0, 1, 1},
	}
)

// writeFinishedRecord writes a TLS Finished handshake message using a pooled
// 64-byte buffer without heap-allocating a finishedMsg struct or stack escape.
func (c *Conn) writeFinishedRecord(verifyData []byte, transcript transcriptHash) (int, error) {
	c.out.Lock()
	defer c.out.Unlock()
	return c.writeFinishedRecordLocked(verifyData, transcript)
}

func (c *Conn) writeFinishedRecordLocked(verifyData []byte, transcript transcriptHash) (int, error) {
	if len(verifyData) <= 60 {
		buf := digest64Pool.Get().(*[64]byte)
		defer digest64Pool.Put(buf)
		buf[0] = typeFinished
		buf[1] = 0
		buf[2] = 0
		buf[3] = byte(len(verifyData))
		copy(buf[4:], verifyData)
		data := buf[:4+len(verifyData)]
		if transcript != nil {
			transcript.Write(data)
		}
		return c.writeRecordLocked(recordTypeHandshake, data)
	}
	data, err := (&finishedMsg{verifyData: verifyData}).marshal()
	if err != nil {
		return 0, err
	}
	if transcript != nil {
		transcript.Write(data)
	}
	return c.writeRecordLocked(recordTypeHandshake, data)
}

// writeHandshakeRecord writes a handshake message to the connection and updates
// the record layer state. If transcript is non-nil the marshaled message is
// written to it.
func (c *Conn) writeHandshakeRecord(msg handshakeMessage, transcript transcriptHash) (int, error) {
	c.out.Lock()
	defer c.out.Unlock()

	switch m := msg.(type) {
	case *clientHelloMsg:
		if m.original != nil {
			if transcript != nil {
				transcript.Write(m.original)
			}
			return c.writeRecordLocked(recordTypeHandshake, m.original)
		}
	case *finishedMsg:
		return c.writeFinishedRecordLocked(m.verifyData, transcript)
	case *keyUpdateMsg:
		idx := 0
		if m.updateRequested {
			idx = 1
		}
		data := keyUpdateBytes[idx][:]
		if transcript != nil {
			transcript.Write(data)
		}
		return c.writeRecordLocked(recordTypeHandshake, data)
	case *endOfEarlyDataMsg:
		data := endOfEarlyDataBytes[:]
		if transcript != nil {
			transcript.Write(data)
		}
		return c.writeRecordLocked(recordTypeHandshake, data)
	case *serverHelloDoneMsg:
		data := serverHelloDoneBytes[:]
		if transcript != nil {
			transcript.Write(data)
		}
		return c.writeRecordLocked(recordTypeHandshake, data)
	}

	bufSize := 2048
	if sm, ok := msg.(interface{ marshaledSize() int }); ok {
		bufSize = max(sm.marshaledSize(), 256)
	}
	buf := getBuf(bufSize)
	defer putBuf(buf)
	b := cryptobyte.GetBuilder(buf[:0])
	defer cryptobyte.PutBuilder(b)
	if err := msg.marshalTo(b); err != nil {
		return 0, err
	}
	data, err := b.Bytes()
	if err != nil {
		return 0, err
	}
	if transcript != nil {
		transcript.Write(data)
	}

	return c.writeRecordLocked(recordTypeHandshake, data)
}

// writeChangeCipherRecord writes a ChangeCipherSpec message to the connection and
// updates the record layer state.
func (c *Conn) writeChangeCipherRecord() error {
	c.out.Lock()
	defer c.out.Unlock()
	_, err := c.writeRecordLocked(recordTypeChangeCipherSpec, ccsPayloadBytes[:])
	return err
}

// readHandshakeBytes reads handshake data until c.hand contains at least n bytes.
func (c *Conn) readHandshakeBytes(n int) error {
	if c.quic != nil {
		return c.quicReadHandshakeBytes(n)
	}
	for c.hand.Len() < n {
		if err := c.readRecord(); err != nil {
			return err
		}
	}
	return nil
}

// readHandshake reads the next handshake message from
// the record layer. If transcript is non-nil, the message
// is written to the passed transcriptHash.
func (c *Conn) readHandshake(transcript transcriptHash) (any, error) {
	if err := c.readHandshakeBytes(4); err != nil {
		return nil, err
	}
	data := c.hand.Bytes()

	maxHandshakeSize := maxHandshake
	// hasVers indicates we're past the first message, forcing someone trying to
	// make us just allocate a large buffer to at least do the initial part of
	// the handshake first.
	if c.haveVers && data[0] == typeCertificate {
		// Since certificate messages are likely to be the only messages that
		// can be larger than maxHandshake, we use a special limit for just
		// those messages.
		maxHandshakeSize = maxHandshakeCertificateMsg
	}

	n := int(data[1])<<16 | int(data[2])<<8 | int(data[3])
	if n > maxHandshakeSize {
		c.sendAlert(alertInternalError)
		return nil, c.in.setErrorLocked(fmt.Errorf("tls: handshake message of length %d bytes exceeds maximum of %d bytes", n, maxHandshakeSize))
	}
	if err := c.readHandshakeBytes(4 + n); err != nil {
		return nil, err
	}
	data = c.hand.Next(4 + n)
	return c.unmarshalHandshakeMessage(data, transcript)
}

func (c *Conn) unmarshalHandshakeMessage(data []byte, transcript transcriptHash) (handshakeMessage, error) {
	var m handshakeMessage
	switch data[0] {
	case typeHelloRequest:
		m = new(helloRequestMsg)
	case typeClientHello:
		m = new(clientHelloMsg)
	case typeServerHello:
		m = new(serverHelloMsg)
	case typeNewSessionTicket:
		if c.vers == VersionTLS13 {
			m = new(newSessionTicketMsgTLS13)
		} else {
			m = new(newSessionTicketMsg)
		}
	case typeCertificate:
		if c.vers == VersionTLS13 {
			m = new(certificateMsgTLS13)
		} else {
			m = new(certificateMsg)
		}
	case typeCertificateRequest:
		if c.vers == VersionTLS13 {
			m = new(certificateRequestMsgTLS13)
		} else {
			m = &certificateRequestMsg{
				hasSignatureAlgorithm: c.vers >= VersionTLS12,
			}
		}
	case typeCertificateStatus:
		m = new(certificateStatusMsg)
	case typeServerKeyExchange:
		m = new(serverKeyExchangeMsg)
	case typeServerHelloDone:
		m = new(serverHelloDoneMsg)
	case typeClientKeyExchange:
		m = new(clientKeyExchangeMsg)
	case typeCertificateVerify:
		m = &certificateVerifyMsg{
			hasSignatureAlgorithm: c.vers >= VersionTLS12,
		}
	case typeFinished:
		m = new(finishedMsg)
	// [uTLS] Commented typeEncryptedExtensions to force
	// utlsHandshakeMessageType to handle it
	// case typeEncryptedExtensions:
	// 	m = new(encryptedExtensionsMsg)
	case typeEndOfEarlyData:
		m = new(endOfEarlyDataMsg)
	case typeKeyUpdate:
		m = new(keyUpdateMsg)
	default:
		// [UTLS SECTION BEGINS]
		var err error
		m, err = c.utlsHandshakeMessageType(data[0]) // see u_conn.go
		if err == nil {
			break
		}
		// [UTLS SECTION ENDS]
		return nil, c.in.setErrorLocked(c.sendAlert(alertUnexpectedMessage))
	}

	// Most handshake message unmarshalers keep slices into data across
	// subsequent readHandshake calls; copy data only for types that retain
	// aliases beyond immediate consumption.
	switch m.(type) {
	case *utlsCompressedCertificateMsg,
		*encryptedExtensionsMsg,
		*finishedMsg,
		*certificateVerifyMsg,
		*newSessionTicketMsgTLS13,
		*serverKeyExchangeMsg,
		*clientKeyExchangeMsg,
		*keyUpdateMsg,
		*helloRequestMsg,
		*serverHelloDoneMsg,
		*endOfEarlyDataMsg:
	case *certificateMsgTLS13:
		// Client certificate verification clones DER bytes via globalCertCache
		// and clones OCSP/SCTs before the next readHandshake, except when a
		// custom VerifyPeerCertificate callback may retain the raw slices.
		if !c.isClient || (c.config != nil && c.config.VerifyPeerCertificate != nil) {
			data = append([]byte(nil), data...)
		}
	default:
		data = append([]byte(nil), data...)
	}

	if !m.unmarshal(data) {
		return nil, c.in.setErrorLocked(c.sendAlert(alertUnexpectedMessage))
	}

	if transcript != nil {
		transcript.Write(data)
	}

	return m, nil
}

var (
	errShutdown = errors.New("tls: protocol is shutdown")
)

// Write writes data to the connection.
//
// As Write calls [Conn.Handshake], in order to prevent indefinite blocking a deadline
// must be set for both [Conn.Read] and Write before Write is called when the handshake
// has not yet completed. See [Conn.SetDeadline], [Conn.SetReadDeadline], and
// [Conn.SetWriteDeadline].
func (c *Conn) Write(b []byte) (int, error) {
	// interlock with Close below
	for {
		x := c.activeCall.Load()
		if x&1 != 0 {
			return 0, net.ErrClosed
		}
		if c.activeCall.CompareAndSwap(x, x+2) {
			break
		}
	}
	defer c.activeCall.Add(-2)

	if err := c.Handshake(); err != nil {
		return 0, err
	}

	c.out.Lock()
	defer c.unlockWrite()

	if err := c.out.err; err != nil {
		return 0, err
	}

	if !c.isHandshakeComplete.Load() {
		return 0, alertInternalError
	}

	if c.closeNotifySent {
		return 0, errShutdown
	}

	// TLS 1.0 is susceptible to a chosen-plaintext
	// attack when using block mode ciphers due to predictable IVs.
	// This can be prevented by splitting each Application Data
	// record into two records, effectively randomizing the IV.
	//
	// https://www.openssl.org/~bodo/tls-cbc.txt
	// https://bugzilla.mozilla.org/show_bug.cgi?id=665814
	// https://www.imperialviolet.org/2012/01/15/beastfollowup.html

	var m int
	if len(b) > 1 && c.vers == VersionTLS10 {
		if _, ok := c.out.cipher.(cipher.BlockMode); ok {
			n, err := c.writeRecordLocked(recordTypeApplicationData, b[:1])
			if err != nil {
				return n, c.out.setErrorLocked(err)
			}
			m, b = 1, b[1:]
		}
	}

	n, err := c.writeRecordLocked(recordTypeApplicationData, b)
	if err != nil {
		return n + m, c.out.setErrorLocked(err)
	}
	return n + m, nil
}

// beginRenegotiation marks the handshake incomplete while checking that c.out
// has not already been closed and recycled concurrently by Close/unlockWrite.
func (c *Conn) beginRenegotiation() error {
	c.out.Lock()
	defer c.out.Unlock()
	if c.closed.Load() || (c.out.err != nil && c.out.cipher == nil) {
		if c.out.err != nil {
			return c.out.err
		}
		return net.ErrClosed
	}
	c.isHandshakeComplete.Store(false)
	return nil
}

// handleRenegotiation processes a HelloRequest handshake message.
func (c *Conn) handleRenegotiation() error {
	if c.vers == VersionTLS13 {
		return errors.New("tls: internal error: unexpected renegotiation")
	}

	msg, err := c.readHandshake(nil)
	if err != nil {
		return err
	}

	helloReq, ok := msg.(*helloRequestMsg)
	if !ok {
		c.sendAlert(alertUnexpectedMessage)
		return unexpectedMessageError(helloReq, msg)
	}

	if !c.isClient {
		return c.sendAlert(alertNoRenegotiation)
	}

	switch c.config.Renegotiation {
	case RenegotiateNever:
		return c.sendAlert(alertNoRenegotiation)
	case RenegotiateOnceAsClient:
		if c.handshakes > 1 {
			return c.sendAlert(alertNoRenegotiation)
		}
	case RenegotiateFreelyAsClient:
		// Ok.
	default:
		c.sendAlert(alertInternalError)
		return errors.New("tls: unknown Renegotiation value")
	}

	c.handshakeMutex.Lock()
	defer c.handshakeMutex.Unlock()

	if err := c.beginRenegotiation(); err != nil {
		return err
	}
	if c.handshakeErr = c.clientHandshake(context.Background()); c.handshakeErr == nil {
		c.handshakes++
	} else {
		// Flush any buffered fatal alert and recycle c.sendBuf on failure.
		c.flush()
	}
	return c.handshakeErr
}

// handlePostHandshakeMessage processes a handshake message arrived after the
// handshake is complete. Up to TLS 1.2, it indicates the start of a renegotiation.
func (c *Conn) handlePostHandshakeMessage() error {
	if c.vers != VersionTLS13 {
		if uc := c.owningUConn(); uc != nil {
			return uc.handleRenegotiation()
		}
		return c.handleRenegotiation()
	}

	msg, err := c.readHandshake(nil)
	if err != nil {
		return err
	}
	c.retryCount++
	if c.retryCount > maxUselessRecords {
		c.sendAlert(alertUnexpectedMessage)
		return c.in.setErrorLocked(errors.New("tls: too many non-advancing records"))
	}

	switch msg := msg.(type) {
	case *newSessionTicketMsgTLS13:
		return c.handleNewSessionTicket(msg)
	case *keyUpdateMsg:
		return c.handleKeyUpdate(msg)
	}
	// The QUIC layer is supposed to treat an unexpected post-handshake CertificateRequest
	// as a QUIC-level PROTOCOL_VIOLATION error (RFC 9001, Section 4.4). Returning an
	// unexpected_message alert here doesn't provide it with enough information to distinguish
	// this condition from other unexpected messages. This is probably fine.
	c.sendAlert(alertUnexpectedMessage)
	return fmt.Errorf("tls: received unexpected handshake message of type %T", msg)
}

func (c *Conn) handleKeyUpdate(keyUpdate *keyUpdateMsg) error {
	if c.quic != nil {
		c.sendAlert(alertUnexpectedMessage)
		return c.in.setErrorLocked(errors.New("tls: received unexpected key update message"))
	}

	cipherSuite := cipherSuiteTLS13ByID(c.cipherSuite)
	if cipherSuite == nil {
		return c.in.setErrorLocked(c.sendAlert(alertInternalError))
	}

	newSecret := cipherSuite.nextTrafficSecret(c.in.trafficSecret)
	c.setTrafficSecret(&c.in, cipherSuite, QUICEncryptionLevelInitial, newSecret)

	if keyUpdate.updateRequested {
		c.out.Lock()
		defer c.out.Unlock()

		if c.closed.Load() || (c.out.err != nil && c.out.cipher == nil) {
			return nil
		}

		// updateRequested = false -> keyUpdateBytes[0]
		if _, err := c.writeRecordLocked(recordTypeHandshake, keyUpdateBytes[0][:]); err != nil {
			// Surface the error at the next write.
			c.out.setErrorLocked(err)
			return nil
		}

		newSecret := cipherSuite.nextTrafficSecret(c.out.trafficSecret)
		c.setTrafficSecret(&c.out, cipherSuite, QUICEncryptionLevelInitial, newSecret)
	}

	return nil
}

// Read reads data from the connection.
//
// As Read calls [Conn.Handshake], in order to prevent indefinite blocking a deadline
// must be set for both Read and [Conn.Write] before Read is called when the handshake
// has not yet completed. See [Conn.SetDeadline], [Conn.SetReadDeadline], and
// [Conn.SetWriteDeadline].
func (c *Conn) Read(b []byte) (int, error) {
	if err := c.Handshake(); err != nil {
		return 0, err
	}
	if len(b) == 0 {
		// Put this after Handshake, in case people were calling
		// Read(nil) for the side effect of the Handshake.
		return 0, nil
	}

	c.in.Lock()
	defer c.unlockRead()

	var directN int
	for c.input.Len() == 0 {
		var err error
		directN, err = c.readRecordInto(b)
		if err != nil {
			return 0, err
		}
		if directN > 0 {
			break
		}
		if c.hand.Len() > 0 {
			for c.hand.Len() > 0 {
				if err := c.handlePostHandshakeMessage(); err != nil {
					return 0, err
				}
			}
			if c.hand.Len() == 0 {
				c.hand.Reset()
			}
		}
	}

	n := directN
	if n == 0 {
		n, _ = c.input.Read(b)
	}

	// If a close-notify alert is waiting, read it so that we can return (n,
	// EOF) instead of (n, nil), to signal to the HTTP response reading
	// goroutine that the connection is now closed. This eliminates a race
	// where the HTTP response reading goroutine would otherwise not observe
	// the EOF until its next read, by which time a client goroutine might
	// have already tried to reuse the HTTP connection for a new request.
	// See https://golang.org/cl/76400046 and https://golang.org/issue/3514
	var readErr error
	if n != 0 && c.input.Len() == 0 && c.rawInput.Len() > 0 &&
		recordType(c.rawInput.Bytes()[0]) == recordTypeAlert {
		readErr = c.readRecord() // will be io.EOF on closeNotify
	}

	return n, readErr
}

// recycleReadBuffersLocked resets rawInput/hand and clears c.input.
// Caller must hold c.in.
func (c *Conn) recycleReadBuffersLocked() {
	if c.buffersRecycled {
		return
	}
	c.buffersRecycled = true
	c.input.Reset(nil)
	if c.rawInput != nil {
		c.rawInput.Reset()
	}
	if c.hand != nil {
		c.hand.Reset()
	}
}

// recycleOutLocked releases sendBuf, returns the pooled write AEAD, and wipes
// the write traffic secret. Caller must hold c.out.
func (c *Conn) recycleOutLocked() {
	if c.sendBuf != nil {
		putBuf(c.sendBuf)
		c.sendBuf = nil
	}
	c.buffering = false
	if c.out.err == nil {
		c.out.err = net.ErrClosed
	}
	c.out.recycleCipherLocked()
}

// unlockWrite releases c.out, recycling write-side pooled state immediately if
// Close ran while Write/CloseWrite held c.out (so Close's c.out.TryLock missed).
func (c *Conn) unlockWrite() {
	recycled := false
	if c.activeCall.Load()&1 != 0 && c.closed.Load() && c.isHandshakeComplete.Load() {
		c.recycleOutLocked()
		recycled = true
	}
	c.out.Unlock()
	// Dekker fallback in case Close published c.closed after our check above
	// and its TryLock missed before c.out.Unlock().
	if !recycled && c.activeCall.Load()&1 != 0 && c.closed.Load() && c.isHandshakeComplete.Load() {
		if c.out.TryLock() {
			if c.isHandshakeComplete.Load() {
				c.recycleOutLocked()
			}
			c.out.Unlock()
		}
	}
}

// recycleClosedLocked recycles read/write pooled buffers and AEAD wrappers and
// wipes secrets on a closed connection. Caller must hold c.in.
func (c *Conn) recycleClosedLocked() {
	c.recycleReadBuffersLocked()
	if c.in.err == nil {
		c.in.err = net.ErrClosed
	}
	c.in.recycleCipherLocked()
	if c.resumptionSecret != nil {
		clear(c.resumptionSecret)
		c.resumptionSecret = nil
	}
	if c.out.TryLock() {
		c.recycleOutLocked()
		c.out.Unlock()
	}
}

// tryRecycleReadBuffers attempts a single non-blocking TryLock on c.in (and
// nested c.out) to recycle pooled buffers, return xorNonceAEAD wrappers, and
// wipe traffic/resumption secrets once the connection is closed.
//
// Nesting c.out.TryLock() under c.in.TryLock() preserves the c.in -> c.out lock
// order and prevents racing with an in-flight Handshake(), which holds c.in
// (and not c.out) while mutating c.out.cipher and c.out.trafficSecret; when
// Handshake/Read exits, its deferred unlockRead() runs tryRecycleReadBuffers.
func (c *Conn) tryRecycleReadBuffers() {
	if !c.in.TryLock() {
		return
	}
	if c.closed.Load() {
		c.recycleClosedLocked()
	} else {
		c.recycleReadBuffersLocked()
	}
	c.in.Unlock()
}

// unlockRead releases c.in, returning an idle rawInput backing buffer to the
// pool (keeping the BytesBuffer identity unchanged for XTLS Vision) and
// recycling all pooled buffers/ciphers immediately if Close ran while c.in
// was held.
func (c *Conn) unlockRead() {
	closed := c.closed.Load()
	if closed {
		c.recycleClosedLocked()
	} else if !c.buffersRecycled && c.input.Len() == 0 && c.rawInput != nil && c.rawInput.Len() == 0 {
		c.input.Reset(nil)
		c.rawInput.Reset()
	}
	c.in.Unlock()
	if !closed && c.closed.Load() {
		c.tryRecycleReadBuffers()
	}
}

// Close closes the connection.
func (c *Conn) Close() error {
	// Interlock with Conn.Write above.
	var x int32
	for {
		x = c.activeCall.Load()
		if x&1 != 0 {
			return net.ErrClosed
		}
		if c.activeCall.CompareAndSwap(x, x|1) {
			break
		}
	}

	// Recycle rawInput/hand/ciphers without sleeping or spawning polling
	// goroutines: try one non-blocking c.in.TryLock() after c.conn.Close(). If
	// a Read or Handshake currently holds c.in, its deferred unlockRead()
	// observes c.closed (published before c.conn.Close() wakes it) and recycles
	// both halves immediately. Registered after the activeCall CAS so only the
	// winning Close call participates.
	defer c.tryRecycleReadBuffers()

	if c.conn == nil {
		c.closed.Store(true)
		return nil
	}
	if x != 0 {
		// io.Writer and io.Closer should not be used concurrently.
		// If Close is called while a Write is currently in-flight,
		// interpret that as a sign that this Close is really just
		// being used to break the Write and/or clean up resources and
		// avoid sending the alertCloseNotify, which may block
		// waiting on handshakeMutex or the c.out mutex.
		c.closed.Store(true)
		return c.conn.Close()
	}

	var alertErr error
	if c.isHandshakeComplete.Load() {
		if err := c.closeNotify(); err != nil {
			alertErr = fmt.Errorf("tls: failed to send closeNotify alert (but connection was closed anyway): %w", err)
		}
	}

	// Publish closure on the read-side cache line after closeNotify() (so a
	// concurrently finishing Read cannot tear down c.out before closeNotify
	// sends the alert) and before c.conn.Close() wakes any blocked Read.
	c.closed.Store(true)

	if err := c.conn.Close(); err != nil {
		return err
	}
	return alertErr
}

var errEarlyCloseWrite = errors.New("tls: CloseWrite called before handshake complete")

// CloseWrite shuts down the writing side of the connection. It should only be
// called once the handshake has completed and does not call CloseWrite on the
// underlying connection. Most callers should just use [Conn.Close].
func (c *Conn) CloseWrite() error {
	if !c.isHandshakeComplete.Load() {
		return errEarlyCloseWrite
	}

	return c.closeNotify()
}

func (c *Conn) closeNotify() error {
	c.out.Lock()
	defer c.unlockWrite()

	if !c.closeNotifySent {
		if c.closed.Load() || (c.out.err != nil && c.out.cipher == nil) {
			if c.out.err != nil {
				return c.out.err
			}
			return net.ErrClosed
		}
		// Set a Write Deadline to prevent possibly blocking forever.
		c.SetWriteDeadline(time.Now().Add(time.Second * 5))
		c.closeNotifyErr = c.sendAlertLocked(alertCloseNotify)
		c.closeNotifySent = true
		// Any subsequent writes will fail.
		c.SetWriteDeadline(time.Now())
	}
	return c.closeNotifyErr
}

// Handshake runs the client or server handshake
// protocol if it has not yet been run.
//
// Most uses of this package need not call Handshake explicitly: the
// first [Conn.Read] or [Conn.Write] will call it automatically.
//
// For control over canceling or setting a timeout on a handshake, use
// [Conn.HandshakeContext] or the [Dialer]'s DialContext method instead.
//
// In order to avoid denial of service attacks, the maximum RSA key size allowed
// in certificates sent by either the TLS server or client is limited to 8192
// bits. This limit can be overridden by setting tlsmaxrsasize in the GODEBUG
// environment variable (e.g. GODEBUG=tlsmaxrsasize=4096).
func (c *Conn) Handshake() error {
	if c.isHandshakeComplete.Load() {
		return nil
	}
	return c.HandshakeContext(context.Background())
}

// HandshakeContext runs the client or server handshake
// protocol if it has not yet been run.
//
// The provided Context must be non-nil. If the context is canceled before
// the handshake is complete, the handshake is interrupted and an error is returned.
// Once the handshake has completed, cancellation of the context will not affect the
// connection.
//
// Most uses of this package need not call HandshakeContext explicitly: the
// first [Conn.Read] or [Conn.Write] will call it automatically.
func (c *Conn) HandshakeContext(ctx context.Context) error {
	if c.isHandshakeComplete.Load() {
		return nil
	}
	// Delegate to unexported method for named return
	// without confusing documented signature.
	return c.handshakeContext(ctx)
}

func (c *Conn) handshakeContext(ctx context.Context) (ret error) {
	// Fast sync/atomic-based exit if there is no handshake in flight and the
	// last one succeeded without an error. Avoids the expensive context setup
	// and mutex for most Read and Write calls.
	if c.isHandshakeComplete.Load() {
		return nil
	}

	handshakeCtx := ctx
	var cancel context.CancelFunc
	if c.quic != nil || !c.isClient || (c.config != nil && c.config.GetClientCertificate != nil) {
		handshakeCtx, cancel = context.WithCancel(ctx)
		// Note: defer this before registering the cancellation callback
		// so that we can tell the difference between the input being canceled and
		// this cancellation. In the former case, we need to close the connection.
		defer cancel()
	}

	if c.quic != nil {
		c.quic.cancelc = handshakeCtx.Done()
		c.quic.cancel = cancel
	} else if ctx.Done() != nil {
		// Register a cancellation callback if this context might be canceled.
		// (The background context cannot).
		//
		// If ctx is canceled before the handshake returns, close the connection
		// to unblock any pending I/O and return the context error.
		var wg sync.WaitGroup
		var ctxErr error
		wg.Add(1)
		stop := context.AfterFunc(ctx, func() {
			defer wg.Done()
			// Close the connection, discarding the error
			if c.conn != nil {
				_ = c.conn.Close()
			}
			ctxErr = ctx.Err()
		})
		defer func() {
			if !stop() {
				wg.Wait()
				if ctxErr != nil {
					// Return context error to user.
					ret = ctxErr
				}
			}
		}()
	}

	c.handshakeMutex.Lock()
	defer c.handshakeMutex.Unlock()

	if err := c.handshakeErr; err != nil {
		return err
	}
	if c.isHandshakeComplete.Load() {
		return nil
	}

	c.in.Lock()
	defer c.unlockRead()

	uc := c.owningUConn()
	if uc != nil {
		uc.beginHandshake()
		defer uc.endHandshake()
		if c.isClient {
			c.handshakeErr = uc.BuildHandshakeState()
		}
	}
	if c.handshakeErr == nil {
		c.handshakeErr = c.handshakeFn(handshakeCtx)
	}
	if uc != nil {
		uc.clearPostHandshakeState()
	}
	if c.handshakeErr == nil {
		c.handshakes++
		if c.hand != nil && c.hand.Len() == 0 {
			c.hand.Reset()
		}
	} else {
		// If an error occurred during the handshake try to flush the
		// alert that might be left in the buffer, and recycle any pooled
		// read buffers and handshake ciphers/secrets so failed handshakes
		// (e.g. DoT) do not leak them.
		c.flush()
		c.recycleReadBuffersLocked()
		if c.quic == nil {
			c.in.recycleCipherLocked()
			if c.resumptionSecret != nil {
				clear(c.resumptionSecret)
				c.resumptionSecret = nil
			}
			c.out.Lock()
			c.out.recycleCipherLocked()
			c.out.Unlock()
		}
	}

	if c.handshakeErr == nil && !c.isHandshakeComplete.Load() {
		c.handshakeErr = errors.New("tls: internal error: handshake should have had a result")
	}
	if c.handshakeErr != nil && c.isHandshakeComplete.Load() {
		panic("tls: internal error: handshake returned an error but is marked successful")
	}

	if c.quic != nil {
		if c.handshakeErr == nil {
			c.quicHandshakeComplete()
			// Provide the 1-RTT read secret now that the handshake is complete.
			// The QUIC layer MUST NOT decrypt 1-RTT packets prior to completing
			// the handshake (RFC 9001, Section 5.7).
			c.quicSetReadSecret(QUICEncryptionLevelApplication, c.cipherSuite, c.in.trafficSecret)
		} else {
			var a alert
			c.out.Lock()
			if !errors.As(c.out.err, &a) {
				a = alertInternalError
			}
			c.out.Unlock()
			// Return an error which wraps both the handshake error and
			// any alert error we may have sent, or alertInternalError
			// if we didn't send an alert.
			// Truncate the text of the alert to 0 characters.
			c.handshakeErr = fmt.Errorf("%w%.0w", c.handshakeErr, AlertError(a))
		}
		close(c.quic.blockedc)
		close(c.quic.signalc)
	}

	return c.handshakeErr
}

// ConnectionState returns basic TLS details about the connection.
func (c *Conn) ConnectionState() ConnectionState {
	c.handshakeMutex.Lock()
	defer c.handshakeMutex.Unlock()
	return c.connectionStateLocked()
}

// var tlsunsafeekm = godebug.New("tlsunsafeekm") // [uTLS] unsupportted

func (c *Conn) connectionStateLocked() ConnectionState {
	var state ConnectionState
	state.HandshakeComplete = c.isHandshakeComplete.Load()
	state.Version = c.vers
	state.NegotiatedProtocol = c.clientProtocol
	state.DidResume = c.didResume
	state.testingOnlyDidHRR = c.didHRR
	// c.curveID is not set on TLS 1.0–1.2 resumptions. Fix that before exposing it.
	state.testingOnlyCurveID = c.curveID
	state.NegotiatedProtocolIsMutual = true
	state.ServerName = c.serverName
	state.CipherSuite = c.cipherSuite
	state.PeerCertificates = c.peerCertificates
	state.VerifiedChains = c.verifiedChains
	state.SignedCertificateTimestamps = c.scts
	state.OCSPResponse = c.ocspResponse
	if (!c.didResume || c.extMasterSecret) && c.vers != VersionTLS13 {
		if c.clientFinishedIsFirst {
			state.TLSUnique = c.clientFinished[:]
		} else {
			state.TLSUnique = c.serverFinished[:]
		}
	}
	if c.config.Renegotiation != RenegotiateNever {
		state.ekm = noEKMBecauseRenegotiation
	} else if c.vers != VersionTLS13 && !c.extMasterSecret {
		state.ekm = func(label string, context []byte, length int) ([]byte, error) {
			// [uTLS SECTION START]
			// Disabling unsupported godebug package
			// if tlsunsafeekm.Value() == "1" {
			// 	tlsunsafeekm.IncNonDefault()
			// 	return c.ekm(label, context, length)
			// }
			// [uTLS SECTION END]
			return noEKMBecauseNoEMS()
		}
	} else {
		state.ekm = c.ekm
	}
	state.ECHAccepted = c.echAccepted
	// [UTLS SECTION START]
	c.utlsConnectionStateLocked(&state)
	// [UTLS SECTION END]
	return state
}

// OCSPResponse returns the stapled OCSP response from the TLS server, if
// any. (Only valid for client connections.)
func (c *Conn) OCSPResponse() []byte {
	c.handshakeMutex.Lock()
	defer c.handshakeMutex.Unlock()

	return c.ocspResponse
}

// VerifyHostname checks that the peer certificate chain is valid for
// connecting to host. If so, it returns nil; if not, it returns an error
// describing the problem.
func (c *Conn) VerifyHostname(host string) error {
	c.handshakeMutex.Lock()
	defer c.handshakeMutex.Unlock()
	if !c.isClient {
		return errors.New("tls: VerifyHostname called on TLS server connection")
	}
	if !c.isHandshakeComplete.Load() {
		return errors.New("tls: handshake has not yet been performed")
	}
	if len(c.verifiedChains) == 0 {
		return errors.New("tls: handshake did not verify certificate chain")
	}
	return c.peerCertificates[0].VerifyHostname(host)
}
