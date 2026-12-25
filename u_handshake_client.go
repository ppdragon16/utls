// Copyright 2022 uTLS Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package tls

import (
	"bytes"
	"compress/zlib"
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
	"sync"

	"github.com/andybalholm/brotli"
	"github.com/klauspost/compress/zstd"
	"github.com/refraction-networking/utls/internal/fips140tls"
	"github.com/refraction-networking/utls/internal/hpke"
	"github.com/refraction-networking/utls/internal/tls13"
)

// This function is called by (*clientHandshakeStateTLS13).readServerCertificate()
// to retrieve the certificate out of a message read by (*Conn).readHandshake()
func (hs *clientHandshakeStateTLS13) utlsReadServerCertificate(msg any) (processedMsg any, decompressedBuf []byte, err error) {
	if hs.c.echAccepted {
		// ClientHelloInner does not advertise compress_certificate (27).
		return nil, nil, nil
	}
	for _, ext := range hs.uconn.Extensions {
		switch ext.(type) {
		case *UtlsCompressCertExtension:
			// Included Compressed Certificate extension
			if len(hs.uconn.certCompressionAlgs) > 0 {
				compressedCertMsg, ok := msg.(*utlsCompressedCertificateMsg)
				if ok {
					if err = transcriptMsg(compressedCertMsg, hs.transcript); err != nil {
						return nil, nil, err
					}
					msg, decompressedBuf, err = hs.decompressCertPooled(*compressedCertMsg)
					if err != nil {
						return nil, nil, fmt.Errorf("tls: failed to decompress certificate message: %w", err)
					} else {
						return msg, decompressedBuf, nil
					}
				}
			}
		default:
			continue
		}
	}
	return nil, nil, nil
}

var (
	brotliCertReaderPool = sync.Pool{New: func() any { return brotli.NewReader(nil) }}
	zlibCertReaderPool   sync.Pool
	zstdCertDecoderPool  sync.Pool
)

func (hs *clientHandshakeStateTLS13) decompressCert(m utlsCompressedCertificateMsg) (*certificateMsgTLS13, error) {
	certMsg, _, err := hs.decompressCertPooled(m)
	return certMsg, err
}

// called by (*clientHandshakeStateTLS13).utlsReadServerCertificate() when UtlsCompressCertExtension is used.
// On success, the caller owns the returned pooled rawMsg buffer and must return it via putBuf once
// certificate verification completes (and after cloning any retained OCSP/SCT slices).
func (hs *clientHandshakeStateTLS13) decompressCertPooled(m utlsCompressedCertificateMsg) (certMsg *certificateMsgTLS13, rawMsg []byte, err error) {
	var (
		decompressed io.Reader
		compressed   bytes.Reader
		c            = hs.c
	)
	compressed.Reset(m.compressedCertificateMessage)
	defer compressed.Reset(nil)

	// Check to see if the peer responded with an algorithm we advertised.
	supportedAlg := false
	for _, alg := range hs.uconn.certCompressionAlgs {
		if m.algorithm == uint16(alg) {
			supportedAlg = true
		}
	}
	if !supportedAlg {
		c.sendAlert(alertBadCertificate)
		return nil, nil, fmt.Errorf("unadvertised algorithm (%d)", m.algorithm)
	}

	// Enforce the uncompressed length limit BEFORE acquiring any decompressor
	// so malicious inputs cannot trigger large allocations or poison pools.
	if m.uncompressedLength > maxHandshakeCertificateMsg {
		c.sendAlert(alertBadCertificate)
		return nil, nil, fmt.Errorf("uncompressed certificate length (%d) exceeds maximum (%d)", m.uncompressedLength, maxHandshakeCertificateMsg)
	}

	buf := getBuf(int(m.uncompressedLength) + 4) // +4 for message type and uint24 length field
	var transferBuf bool
	defer func() {
		if !transferBuf {
			putBuf(buf)
		}
	}()
	buf[0] = typeCertificate
	buf[1] = uint8(m.uncompressedLength >> 16)
	buf[2] = uint8(m.uncompressedLength >> 8)
	buf[3] = uint8(m.uncompressedLength)

	switch CertCompressionAlgo(m.algorithm) {
	case CertCompressionBrotli:
		br := brotliCertReaderPool.Get().(*brotli.Reader)
		if err = br.Reset(&compressed); err != nil {
			c.sendAlert(alertBadCertificate)
			return nil, nil, fmt.Errorf("failed to reset brotli reader: %w", err)
		}
		var brOK bool
		defer func() {
			if brOK && br.Reset(nil) == nil {
				brotliCertReaderPool.Put(br)
			}
		}()
		decompressed = br

		if err = readExactDecompressed(c, decompressed, buf[4:], m.uncompressedLength); err != nil {
			return nil, nil, err
		}
		brOK = true

	case CertCompressionZlib:
		var rc io.ReadCloser
		if v := zlibCertReaderPool.Get(); v != nil {
			rc = v.(io.ReadCloser)
			if err = rc.(zlib.Resetter).Reset(&compressed, nil); err != nil {
				c.sendAlert(alertBadCertificate)
				return nil, nil, fmt.Errorf("failed to open zlib reader: %w", err)
			}
		} else {
			rc, err = zlib.NewReader(&compressed)
			if err != nil {
				c.sendAlert(alertBadCertificate)
				return nil, nil, fmt.Errorf("failed to open zlib reader: %w", err)
			}
		}
		var rcOK bool
		defer func() {
			closeErr := rc.Close()
			if rcOK && closeErr == nil {
				zlibCertReaderPool.Put(rc)
			}
		}()
		decompressed = rc

		if err = readExactDecompressed(c, decompressed, buf[4:], m.uncompressedLength); err != nil {
			return nil, nil, err
		}
		rcOK = true

	case CertCompressionZstd:
		var dec *zstd.Decoder
		if v := zstdCertDecoderPool.Get(); v != nil {
			dec = v.(*zstd.Decoder)
		} else {
			dec, err = zstd.NewReader(
				nil,
				zstd.WithDecoderConcurrency(1),
				zstd.WithDecoderMaxWindow(8<<20),
				zstd.WithDecoderMaxMemory(8<<20),
				zstd.WithDecodeAllCapLimit(true),
			)
			if err != nil {
				c.sendAlert(alertBadCertificate)
				return nil, nil, fmt.Errorf("failed to open zstd reader: %w", err)
			}
		}
		// DecodeAll writes directly into dst without allocating a streaming
		// window ringbuffer; WithDecodeAllCapLimit(true) plus the 3-index
		// capacity cap strictly bounds decoded output to m.uncompressedLength
		// (<= maxHandshakeCertificateMsg) while still allowing standard RFC 8879
		// streaming zstd frames with up to an 8 MiB Window_Descriptor.
		var out []byte
		out, err = dec.DecodeAll(m.compressedCertificateMessage, buf[4:4:4+m.uncompressedLength])
		if err != nil {
			dec.Close()
			c.sendAlert(alertBadCertificate)
			return nil, nil, err
		}
		zstdCertDecoderPool.Put(dec)
		if uint32(len(out)) != m.uncompressedLength {
			c.sendAlert(alertBadCertificate)
			err = fmt.Errorf("decompressed len (%d) does not match specified len (%d)", len(out), m.uncompressedLength)
			return nil, nil, err
		}
		if len(out) > 0 && &out[0] != &buf[4] {
			copy(buf[4:], out)
		}

	default:
		c.sendAlert(alertBadCertificate)
		err = fmt.Errorf("unsupported algorithm (%d)", m.algorithm)
		return nil, nil, err
	}

	certMsg = new(certificateMsgTLS13)
	if !certMsg.unmarshal(buf) {
		err = c.sendAlert(alertUnexpectedMessage)
		return nil, nil, err
	}
	transferBuf = true
	return certMsg, buf, nil
}

func readExactDecompressed(c *Conn, decompressed io.Reader, dst []byte, expected uint32) error {
	n, err := io.ReadFull(decompressed, dst)
	if err != nil {
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			// If, after decompression, the specified length does not match the actual length, the party
			// receiving the invalid message MUST abort the connection with the "bad_certificate" alert.
			// https://datatracker.ietf.org/doc/html/rfc8879#section-4
			c.sendAlert(alertBadCertificate)
			return fmt.Errorf("decompressed len (%d) does not match specified len (%d)", n, expected)
		}
		c.sendAlert(alertBadCertificate)
		return err
	}
	// Verify the decompressed stream ends right at uncompressedLength (RFC 8879 §4)
	// and drive trailing checksum verification (e.g., zlib Adler-32).
	var extra [1]byte
	if extraN, extraErr := decompressed.Read(extra[:]); extraN > 0 || (extraErr != nil && !errors.Is(extraErr, io.EOF)) {
		c.sendAlert(alertBadCertificate)
		if extraN > 0 {
			return fmt.Errorf("decompressed len exceeds specified len (%d)", expected)
		}
		return extraErr
	}
	return nil
}

// to be called in (*clientHandshakeStateTLS13).handshake(),
// after hs.readServerFinished() and before hs.sendClientCertificate()
func (hs *clientHandshakeStateTLS13) serverFinishedReceived() error {
	if err := hs.sendClientEncryptedExtensions(); err != nil {
		return err
	}
	return nil
}

func (hs *clientHandshakeStateTLS13) sendClientEncryptedExtensions() error {
	c := hs.c
	if c.utls.applicationSettingsCodepoint != 0 {
		clientEncryptedExtensions := &utlsClientEncryptedExtensionsMsg{
			applicationSettingsCodepoint: c.utls.applicationSettingsCodepoint,
			applicationSettings:          c.utls.localApplicationSettings,
		}
		if _, err := c.writeHandshakeRecord(clientEncryptedExtensions, hs.transcript); err != nil {
			return err
		}
	}

	return nil
}

func (hs *clientHandshakeStateTLS13) utlsReadServerParameters(encryptedExtensions *encryptedExtensionsMsg) error {
	codepoint := encryptedExtensions.utls.applicationSettingsCodepoint
	if codepoint != 0 {
		var neededMask uint8
		var offeredProtos []string
		switch codepoint {
		case utlsExtensionApplicationSettings:
			neededMask = 1
			offeredProtos = hs.c.utls.offeredALPSOld
		case utlsExtensionApplicationSettingsNew:
			neededMask = 2
			offeredProtos = hs.c.utls.offeredALPSNew
		}
		if hs.c.echAccepted || neededMask == 0 || hs.c.utls.offeredALPSMask&neededMask == 0 {
			return errors.New("tls: server sent unsolicited application settings extension")
		}
		if hs.uconn.vers < VersionTLS13 {
			return errors.New("tls: server sent application settings at invalid version")
		}
		if len(hs.uconn.clientProtocol) == 0 {
			return errors.New("tls: server sent application settings without ALPN")
		}
		if len(offeredProtos) > 0 && !slices.Contains(offeredProtos, hs.uconn.clientProtocol) {
			return errors.New("tls: server sent application settings for unoffered ALPN protocol")
		}
	}

	hs.c.utls.peerApplicationSettings = encryptedExtensions.utls.applicationSettings
	hs.c.utls.applicationSettingsCodepoint = codepoint

	if hs.c.utls.applicationSettingsCodepoint != 0 {
		// Check if the ALPN selected by the server exists in the client's list.
		if alps, ok := hs.uconn.config.ApplicationSettings[hs.uconn.clientProtocol]; ok {
			hs.c.utls.localApplicationSettings = alps
		} else {
			// return errors.New("tls: server selected ALPN doesn't match a client ALPS")
			return nil // ignore if client doesn't have ALPS in use.
			// TODO: is this a issue or not?
		}
	}

	return nil
}

func (c *Conn) makeECHClientContext() (*echClientContext, error) {
	if c.config.MinVersion != 0 && c.config.MinVersion < VersionTLS13 {
		return nil, errors.New("tls: MinVersion must be >= VersionTLS13 if EncryptedClientHelloConfigList is populated")
	}
	if c.config.MaxVersion != 0 && c.config.MaxVersion <= VersionTLS12 {
		return nil, errors.New("tls: MaxVersion must be >= VersionTLS13 if EncryptedClientHelloConfigList is populated")
	}
	echConfigs, err := parseECHConfigList(c.config.EncryptedClientHelloConfigList)
	if err != nil {
		return nil, err
	}
	echConfig := pickECHConfig(echConfigs)
	if echConfig == nil {
		return nil, errors.New("tls: EncryptedClientHelloConfigList contains no valid configs")
	}
	ech := &echClientContext{config: echConfig}
	echPK, err := hpke.ParseHPKEPublicKey(ech.config.KemID, ech.config.PublicKey)
	if err != nil {
		return nil, err
	}
	suite, err := pickECHCipherSuite(ech.config.SymmetricCipherSuite)
	if err != nil {
		return nil, err
	}
	ech.kdfID, ech.aeadID = suite.KDFID, suite.AEADID
	var infoBuf [256]byte
	info := append(infoBuf[:0], "tls ech\x00"...)
	info = append(info, ech.config.raw...)
	ech.encapsulatedKey, ech.hpkeContext, err = hpke.SetupSender(ech.config.KemID, suite.KDFID, suite.AEADID, echPK, info)
	if err != nil {
		return nil, err
	}
	return ech, nil
}

// makeECHInnerClientHello constructs a ClientHelloInner skeleton for UConn's
// real-ECH MarshalClientHello path without performing the wasted ML-KEM/ECDHE
// key generation or duplicate HPKE SetupSender of Conn.makeClientHello.
func (c *Conn) makeECHInnerClientHello() (*clientHelloMsg, error) {
	config := c.config

	serverName := c.effectiveServerName()
	if len(serverName) == 0 && !config.InsecureSkipVerify && len(config.InsecureServerNameToVerify) == 0 {
		return nil, errors.New("tls: at least one of ServerName, InsecureSkipVerify or InsecureServerNameToVerify must be specified in the tls.Config")
	}

	nextProtosLength := 0
	for _, proto := range config.NextProtos {
		if l := len(proto); l == 0 || l > 255 {
			return nil, errors.New("tls: invalid NextProtos value")
		} else {
			nextProtosLength += 1 + l
		}
	}
	if nextProtosLength > 0xffff {
		return nil, errors.New("tls: NextProtos values too large")
	}

	supportedVersions := c.effectiveSupportedVersions(roleClient)
	if len(supportedVersions) == 0 {
		return nil, errors.New("tls: no supported versions satisfy MinVersion and MaxVersion")
	}
	maxVersion := c.effectiveMaxSupportedVersion(roleClient)

	hello := &clientHelloMsg{
		vers:                 min(maxVersion, VersionTLS12),
		compressionMethods:   []uint8{compressionNone},
		random:               make([]byte, 32),
		ocspStapling:         true,
		scts:                 true,
		serverName:           hostnameInSNI(serverName),
		alpnProtocols:        config.NextProtos,
		supportedVersions:    supportedVersions,
		encryptedClientHello: []byte{1}, // indicate inner hello
	}

	if c.handshakes > 0 && c.secureRenegotiation {
		hello.secureRenegotiation = c.clientFinished[:]
	}

	if _, err := io.ReadFull(config.rand(), hello.random); err != nil {
		return nil, errors.New("tls: short read from Rand: " + err.Error())
	}

	if hello.supportedVersions[0] == VersionTLS13 {
		if fips140tls.Required() {
			hello.cipherSuites = append([]uint16(nil), defaultCipherSuitesTLS13FIPS...)
		} else if hasAESGCMHardwareSupport {
			hello.cipherSuites = append([]uint16(nil), defaultCipherSuitesTLS13...)
		} else {
			hello.cipherSuites = append([]uint16(nil), defaultCipherSuitesTLS13NoAES...)
		}
	}

	if c.quic != nil {
		p, err := c.quicGetTransportParameters()
		if err != nil {
			return nil, err
		}
		if p == nil {
			p = []byte{}
		}
		hello.quicTransportParameters = p
	}

	return hello, nil
}

func (c *Conn) makeClientHelloForApplyPreset(dst *PubClientHelloMsg) (*PubClientHelloMsg, *echClientContext, error) {
	config := c.config

	serverName := c.effectiveServerName()
	// [UTLS SECTION START]
	if len(serverName) == 0 && !config.InsecureSkipVerify && len(config.InsecureServerNameToVerify) == 0 {
		return nil, nil, errors.New("tls: at least one of ServerName, InsecureSkipVerify or InsecureServerNameToVerify must be specified in the tls.Config")
	}
	// [UTLS SECTION END]

	nextProtosLength := 0
	for _, proto := range config.NextProtos {
		if l := len(proto); l == 0 || l > 255 {
			return nil, nil, errors.New("tls: invalid NextProtos value")
		} else {
			nextProtosLength += 1 + l
		}
	}
	if nextProtosLength > 0xffff {
		return nil, nil, errors.New("tls: NextProtos values too large")
	}

	maxVersion := c.effectiveMaxSupportedVersion(roleClient)
	if maxVersion == 0 {
		return nil, nil, errors.New("tls: no supported versions satisfy MinVersion and MaxVersion")
	}

	var supportedCurves []CurveID
	if maxVersion == VersionTLS13 && len(config.CurvePreferences) != 0 {
		supportedCurves = config.curvePreferences(maxVersion)
		if len(supportedCurves) == 0 {
			return nil, nil, errors.New("tls: no supported elliptic curves for ECDHE")
		}
	}

	var ech *echClientContext
	if len(c.config.EncryptedClientHelloConfigList) > 0 {
		var err error
		ech, err = c.makeECHClientContext()
		if err != nil {
			return nil, nil, err
		}
	}

	// Note: random, sessionId, cipherSuites, and supportedCurves are populated
	// directly by ApplyPreset/ApplyConfig (ApplyPreset batches random +
	// greaseSeed + sessionId into one rand read and copies p.CipherSuites;
	// SupportedCurvesExtension.writeToUConn overwrites supportedCurves), so we
	// skip building discarded default slices here. Reuse uconn.HandshakeState.Hello
	// allocated in newUClient when available.
	hello := dst
	if hello == nil {
		hello = &PubClientHelloMsg{}
	}
	*hello = PubClientHelloMsg{
		Vers:                         maxVersion,
		Ems:                          true,
		OcspStapling:                 true,
		Scts:                         true,
		ServerName:                   hostnameInSNI(serverName),
		SupportedCurves:              supportedCurves,
		SecureRenegotiationSupported: true,
		AlpnProtocols:                config.NextProtos,
		defaultBytes:                 [2]uint8{compressionNone, pointFormatUncompressed},
	}
	sv := c.appendEffectiveSupportedVersions(hello.defaultVersions[:0], roleClient)
	hello.SupportedVersions = sv[:len(sv):len(sv)]
	hello.CompressionMethods = hello.defaultBytes[0:1:1]
	hello.SupportedPoints = hello.defaultBytes[1:2:2]

	// The version at the beginning of the ClientHello was capped at TLS 1.2
	// for compatibility reasons. The supported_versions extension is used
	// to negotiate versions now. See RFC 8446, Section 4.2.1.
	if hello.Vers > VersionTLS12 {
		hello.Vers = VersionTLS12
	}

	if c.handshakes > 0 && c.secureRenegotiation {
		hello.SecureRenegotiation = c.clientFinished[:]
	}

	if maxVersion >= VersionTLS12 {
		hello.SupportedSignatureAlgorithms = supportedSignatureAlgorithms()
	}
	if testingOnlyForceClientHelloSignatureAlgorithms != nil {
		hello.SupportedSignatureAlgorithms = testingOnlyForceClientHelloSignatureAlgorithms
	}

	if ech != nil {
		hello.encryptedClientHello = []byte{1} // indicate inner hello
		// We need to explicitly set these 1.2 fields to nil, as we do not
		// marshal them when encoding the inner hello, otherwise transcripts
		// will later mismatch.
		hello.SupportedPoints = nil
		hello.TicketSupported = false
		hello.SecureRenegotiationSupported = false
		hello.Ems = false
	}

	return hello, ech, nil
}

// clientHandshakeWithOneState checks that exactly one expected state is set (1.2 or 1.3)
// and performs client TLS handshake with that state
func (c *UConn) clientHandshake(ctx context.Context) (err error) {
	// [uTLS section begins]
	hello := c.HandshakeState.Hello.copyToPrivate(&c.privateHelloVal, c.privateKeySharesVal[:])
	ech := c.echCtx
	defer func() {
		if c.HandshakeState.Hello != nil {
			hello.copyToPublic(c.HandshakeState.Hello)
		} else {
			c.HandshakeState.Hello = hello.getPublicPtr()
		}
	}()

	sessionIsLocked := c.utls.sessionController.isSessionLocked()

	// after this point exactly 1 out of 2 HandshakeState pointers is non-nil,
	// useTLS13 variable tells which pointer
	// [uTLS section ends]

	if c.config == nil {
		c.config = defaultConfig()
	}

	// This may be a renegotiation handshake, in which case some fields
	// need to be reset.
	c.didResume = false

	// [uTLS section begins]
	// don't make new ClientHello, use hs.hello
	// preserve the checks from beginning and end of makeClientHello()
	if len(c.effectiveServerName()) == 0 && !c.config.InsecureSkipVerify && len(c.config.InsecureServerNameToVerify) == 0 {
		return errors.New("tls: at least one of ServerName, InsecureSkipVerify or InsecureServerNameToVerify must be specified in the tls.Config")
	}

	if err := validateALPNProtocols(c.config.NextProtos); err != nil {
		return err
	}
	if err := validateALPNProtocols(hello.alpnProtocols); err != nil {
		return err
	}

	if c.handshakes > 0 && c.secureRenegotiation {
		hello.secureRenegotiation = c.clientFinished[:]
	}

	var (
		session     *SessionState
		earlySecret *tls13.EarlySecret
		binderKey   []byte
	)
	if c.handshakes == 0 {
		if !sessionIsLocked {
			// [uTLS section ends]

			session, earlySecret, binderKey, err = c.loadSession(hello)

			// [uTLS section start]
		} else {
			session = c.HandshakeState.Session

			if c.HandshakeState.State13.EarlySecret != nil && session != nil {
				if cipherSuite := cipherSuiteTLS13ByID(session.cipherSuite); cipherSuite != nil {
					earlySecret = tls13.NewEarlySecretFromSecret(cipherSuite.hash, c.HandshakeState.State13.EarlySecret)
				}
			}

			binderKey = c.HandshakeState.State13.BinderKey
		}
	}
	// [uTLS section ends]
	if err != nil {
		return err
	}
	if session != nil && c.effectiveClientSessionCache() != nil {
		defer func() {
			// If we got a handshake failure when resuming a session, throw away
			// the session ticket. See RFC 5077, Section 3.2.
			//
			// RFC 8446 makes no mention of dropping tickets on failure, but it
			// does require servers to abort on invalid binders, so we need to
			// delete tickets to recover from a corrupted PSK.
			if err != nil {
				if cacheKey := c.clientSessionCacheKey(); cacheKey != "" {
					if cache := c.effectiveClientSessionCache(); cache != nil {
						cache.Put(cacheKey, nil)
					}
				}
			}
		}()
	}

	if ech != nil && c.clientHelloBuildStatus != BuildByUtls {
		// Split hello into inner and outer
		ech.innerHello = hello.clone()

		// Overwrite the server name in the outer hello with the public facing
		// name, and strip inner PSK / early_data from the outer hello per
		// RFC 9849 §6.1.
		hello.serverName = string(ech.config.PublicName)
		hello.pskIdentities = nil
		hello.pskBinders = nil
		hello.earlyData = false
		// Generate a new random for the outer hello.
		hello.random = make([]byte, 32)
		_, err = io.ReadFull(c.config.rand(), hello.random)
		if err != nil {
			return errors.New("tls: short read from Rand: " + err.Error())
		}

		// NOTE: we don't do PSK GREASE, in line with boringssl, it's meant to
		// work around _possibly_ broken middleboxes, but there is little-to-no
		// evidence that this is actually a problem.

		if err := computeAndUpdateOuterECHExtension(hello, ech.innerHello, ech, true); err != nil {
			return err
		}
	}

	c.serverName = hello.serverName

	if _, err := c.writeHandshakeRecord(hello, nil); err != nil {
		return err
	}

	if hello.earlyData {
		suite := cipherSuiteTLS13ByID(session.cipherSuite)
		transcript := PooledHashNew(suite.hash)
		defer PooledHashPut(transcript)
		if err := transcriptMsg(hello, transcript); err != nil {
			return err
		}
		earlyTrafficSecret := earlySecret.ClientEarlyTrafficSecret(transcript)
		c.quicSetWriteSecret(QUICEncryptionLevelEarly, suite.id, earlyTrafficSecret)
	}

	// serverHelloMsg is not included in the transcript
	msg, err := c.readHandshake(nil)
	if err != nil {
		return err
	}

	serverHello, ok := msg.(*serverHelloMsg)
	if !ok {
		c.sendAlert(alertUnexpectedMessage)
		return unexpectedMessageError(serverHello, msg)
	}

	if err := c.pickTLSVersion(serverHello); err != nil {
		return err
	}

	// If we are negotiating a protocol version that's lower than what we
	// support, check for the server downgrade canaries.
	// See RFC 8446, Section 4.1.3.
	maxVers := c.effectiveMaxSupportedVersion(roleClient)
	tls12Downgrade := string(serverHello.random[24:]) == downgradeCanaryTLS12
	tls11Downgrade := string(serverHello.random[24:]) == downgradeCanaryTLS11
	if maxVers == VersionTLS13 && c.vers <= VersionTLS12 && (tls12Downgrade || tls11Downgrade) ||
		maxVers == VersionTLS12 && c.vers <= VersionTLS11 && tls11Downgrade {
		c.sendAlert(alertIllegalParameter)
		return errors.New("tls: downgrade attempt detected, possibly due to a MitM attack or a broken middlebox")
	}

	// uTLS: populate handshake state directly without redundant Hello/ServerHello
	// struct round-trips through toPrivate13/toPublic13.
	c.HandshakeState.ServerHello = serverHello.copyToPublic(&c.serverHelloVal)
	if c.vers == VersionTLS13 {
		var ksPrivate keySharePrivateKeys
		var ksPtr *keySharePrivateKeys
		existingKS := c.HandshakeState.State13.KeyShareKeys
		if existingKS != nil {
			ksPrivate = keySharePrivateKeys{
				curveID:    existingKS.CurveID,
				ecdhe:      existingKS.Ecdhe,
				extraEcdhe: existingKS.extraEcdhe,
				mlkemGroup: existingKS.mlkemGroup,
				mlkem:      existingKS.Mlkem,
				mlkemEcdhe: existingKS.MlkemEcdhe,
				extraMlkem: existingKS.extraMlkem,
			}
			ksPtr = &ksPrivate
		} else if c.HandshakeState.State13.EcdheKey != nil {
			ksPrivate.ecdhe = c.HandshakeState.State13.EcdheKey
			ksPtr = &ksPrivate
		}
		hs13 := clientHandshakeStateTLS13{
			c:             c.HandshakeState.C,
			serverHello:   serverHello,
			hello:         hello,
			keyShareKeys:  ksPtr,
			session:       c.HandshakeState.Session,
			binderKey:     c.HandshakeState.State13.BinderKey,
			certReq:       c.HandshakeState.State13.CertReq.toPrivate(),
			usingPSK:      c.HandshakeState.State13.UsingPSK,
			sentDummyCCS:  c.HandshakeState.State13.SentDummyCCS,
			suite:         c.HandshakeState.State13.Suite.toPrivate(),
			transcript:    c.HandshakeState.State13.Transcript,
			trafficSecret: c.HandshakeState.State13.TrafficSecret,
			echContext:    ech,
			uconn:         c.HandshakeState.uconn,
			ctx:           ctx,
		}
		hs13.earlySecret = earlySecret
		if session != nil && session.cipherSuite != 0 && c.HandshakeState.MasterSecret != nil {
			if suite := cipherSuiteTLS13ByID(session.cipherSuite); suite != nil {
				hs13.masterSecret = tls13.NewMasterSecretFromSecret(suite.hash, c.HandshakeState.MasterSecret)
			}
		}
		if !sessionIsLocked {
			hs13.binderKey = binderKey
			hs13.session = session
		}
		// In TLS 1.3, session tickets are delivered after the handshake.
		err = hs13.handshake()
		c.HandshakeState.C = hs13.c
		if hs13.serverHello != serverHello {
			c.HandshakeState.ServerHello = hs13.serverHello.copyToPublic(&c.serverHelloVal)
		}
		c.HandshakeState.Session = hs13.session
		c.HandshakeState.MasterSecret = hs13.masterSecret.Secret()
		var outKS *KeySharePrivateKeys
		if hs13.keyShareKeys != nil {
			if existingKS != nil {
				*existingKS = KeySharePrivateKeys{
					CurveID:    hs13.keyShareKeys.curveID,
					Ecdhe:      hs13.keyShareKeys.ecdhe,
					extraEcdhe: hs13.keyShareKeys.extraEcdhe,
					mlkemGroup: hs13.keyShareKeys.mlkemGroup,
					Mlkem:      hs13.keyShareKeys.mlkem,
					MlkemEcdhe: hs13.keyShareKeys.mlkemEcdhe,
					extraMlkem: hs13.keyShareKeys.extraMlkem,
				}
				outKS = existingKS
			} else {
				outKS = hs13.keyShareKeys.ToPublic()
			}
		}
		c.HandshakeState.State13 = TLS13OnlyState{
			KeyShareKeys:  outKS,
			EarlySecret:   hs13.earlySecret.Secret(),
			BinderKey:     hs13.binderKey,
			CertReq:       hs13.certReq.toPublic(),
			UsingPSK:      hs13.usingPSK,
			SentDummyCCS:  hs13.sentDummyCCS,
			Suite:         hs13.suite.copyToPublic(&c.suite13Val),
			TrafficSecret: hs13.trafficSecret,
			Transcript:    hs13.transcript,
		}
		c.HandshakeState.State12 = TLS12OnlyState{}
		c.HandshakeState.uconn = hs13.uconn
		return err
	}

	hs12 := clientHandshakeState{
		c:            c.HandshakeState.C,
		serverHello:  serverHello,
		hello:        hello,
		suite:        c.HandshakeState.State12.Suite.getPrivatePtr(),
		session:      session,
		masterSecret: c.HandshakeState.MasterSecret,
		finishedHash: c.HandshakeState.State12.FinishedHash.getPrivateObj(),
		uconn:        c.HandshakeState.uconn,
		ctx:          ctx,
	}
	err = hs12.handshake()
	c.HandshakeState.C = hs12.c
	if hs12.serverHello != serverHello {
		c.HandshakeState.ServerHello = hs12.serverHello.getPublicPtr()
	}
	c.HandshakeState.Session = hs12.session
	c.HandshakeState.MasterSecret = hs12.masterSecret
	c.HandshakeState.State12 = TLS12OnlyState{
		Suite:        hs12.suite.getPublicObj(),
		FinishedHash: hs12.finishedHash.getPublicObj(),
	}
	c.HandshakeState.State13 = TLS13OnlyState{}
	c.HandshakeState.uconn = hs12.uconn
	if err != nil {
		return err
	}
	return nil
}

func (c *UConn) echTranscriptMsg(outer *clientHelloMsg, echCtx *echClientContext) (err error) {
	// Recreate the inner ClientHello from its compressed form using server's decodeInnerClientHello function.
	// See https://github.com/refraction-networking/utls/blob/e430876b1d82fdf582efc57f3992d448e7ab3d8a/ech.go#L276-L283
	encodedInner := echCtx.encodedInner
	if encodedInner == nil {
		var outerExtsBuf [32]uint16
		innerPool := getBuf(512)
		defer func() {
			clear(encodedInner)
			clear(innerPool[:cap(innerPool)])
			putBuf(innerPool)
		}()
		encodedInner, err = encodeInnerClientHelloReorderOuterExtsInto(innerPool[:0], echCtx.innerHello, int(echCtx.config.MaxNameLength), c.extensionsListAppend(outerExtsBuf[:0]))
		if err != nil {
			return err
		}
	}

	reconBuf := getBuf(len(outer.original))
	var reconBytes []byte
	defer func() {
		clear(reconBytes)
		clear(reconBuf[:cap(reconBuf)])
		putBuf(reconBuf)
	}()
	reconBytes, err = reconstructInnerClientHelloBytes(outer, encodedInner, reconBuf[:0])
	if err != nil {
		return err
	}
	echCtx.innerTranscript.Write(reconBytes)
	return nil
}
