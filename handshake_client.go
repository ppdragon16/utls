// Copyright 2009 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package tls

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/mlkem"
	"crypto/rsa"
	"crypto/subtle"
	"crypto/x509"
	"errors"
	"fmt"
	"hash"
	"io"
	"net/netip"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/refraction-networking/utls/cryptobyte"
	"github.com/refraction-networking/utls/internal/byteorder"
	"github.com/refraction-networking/utls/internal/fips140tls"
	"github.com/refraction-networking/utls/internal/hkdf"
	"github.com/refraction-networking/utls/internal/hpke"
	"github.com/refraction-networking/utls/internal/tls13"
)

type clientHandshakeState struct {
	c            *Conn
	ctx          context.Context
	serverHello  *serverHelloMsg
	hello        *clientHelloMsg
	suite        *cipherSuite
	finishedHash finishedHash
	masterSecret []byte
	session      *SessionState // the session being resumed
	ticket       []byte        // a fresh ticket received during this handshake

	uconn *UConn // [uTLS]
}

var (
	testingOnlyForceClientHelloSignatureAlgorithms []SignatureScheme
	defaultCompressionMethods                      = []uint8{compressionNone}
	defaultSupportedPoints                         = []uint8{pointFormatUncompressed}
	defaultPSKModes                                = []uint8{pskModeDHE}
)

func (c *Conn) makeClientHello() (*clientHelloMsg, *keySharePrivateKeys, *echClientContext, error) {
	hello, keyShareKeys, ech, _, err := c.makeClientHelloWithScratch(false, nil)
	return hello, keyShareKeys, ech, err
}

func (c *Conn) makeClientHelloPooled(poolKS bool) (*clientHelloMsg, *keySharePrivateKeys, *echClientContext, []byte, error) {
	return c.makeClientHelloWithScratch(poolKS, nil)
}

func (c *Conn) makeClientHelloWithScratch(poolKS bool, scratch *privateHelloScratch) (*clientHelloMsg, *keySharePrivateKeys, *echClientContext, []byte, error) {
	config := c.config

	// [UTLS SECTION START]
	serverName := c.effectiveServerName()
	if len(serverName) == 0 && !config.InsecureSkipVerify && len(config.InsecureServerNameToVerify) == 0 {
		return nil, nil, nil, nil, errors.New("tls: at least one of ServerName, InsecureSkipVerify or InsecureServerNameToVerify must be specified in the tls.Config")
	}
	// [UTLS SECTION END]

	nextProtosLength := 0
	for _, proto := range config.NextProtos {
		if l := len(proto); l == 0 || l > 255 {
			return nil, nil, nil, nil, errors.New("tls: invalid NextProtos value")
		} else {
			nextProtosLength += 1 + l
		}
	}
	if nextProtosLength > 0xffff {
		return nil, nil, nil, nil, errors.New("tls: NextProtos values too large")
	}

	supportedVersions := c.effectiveSupportedVersions(roleClient)
	if len(supportedVersions) == 0 {
		return nil, nil, nil, nil, errors.New("tls: no supported versions satisfy MinVersion and MaxVersion")
	}
	maxVersion := c.effectiveMaxSupportedVersion(roleClient)

	var (
		compressionMethods []uint8
		supportedCurves    []CurveID
		supportedPoints    []uint8
	)
	if c.quic != nil || c.utls.sessionController == nil {
		// Standard TLS / QUIC never expose clientHelloMsg via UConn.HandshakeState.Hello,
		// so read-only slices are safe to share without cloning per handshake.
		compressionMethods = defaultCompressionMethods
		supportedCurves = config.curvePreferencesReadOnly(maxVersion)
		supportedPoints = defaultSupportedPoints
	} else {
		compressionMethods = []uint8{compressionNone}
		supportedCurves = config.curvePreferences(maxVersion)
		supportedPoints = []uint8{pointFormatUncompressed}
	}

	var hello *clientHelloMsg
	if scratch != nil {
		hello = &scratch.hello
	} else {
		hello = &clientHelloMsg{}
	}
	*hello = clientHelloMsg{
		vers:                         maxVersion,
		compressionMethods:           compressionMethods,
		extendedMasterSecret:         true,
		ocspStapling:                 true,
		scts:                         true,
		serverName:                   hostnameInSNI(serverName),
		supportedCurves:              supportedCurves,
		supportedPoints:              supportedPoints,
		secureRenegotiationSupported: true,
		alpnProtocols:                config.NextProtos,
		supportedVersions:            supportedVersions,
	}

	// The version at the beginning of the ClientHello was capped at TLS 1.2
	// for compatibility reasons. The supported_versions extension is used
	// to negotiate versions now. See RFC 8446, Section 4.2.1.
	if hello.vers > VersionTLS12 {
		hello.vers = VersionTLS12
	}

	if c.handshakes > 0 && c.secureRenegotiation {
		hello.secureRenegotiation = c.clientFinished[:]
	}

	tls13Only := len(hello.supportedVersions) == 1 && hello.supportedVersions[0] == VersionTLS13
	hasTLS13 := len(hello.supportedVersions) > 0 && hello.supportedVersions[0] == VersionTLS13
	usePrecomputedSuites := !tls13Only && config.CipherSuites == nil && (c.quic != nil || c.utls.sessionController == nil) && maxVersion >= VersionTLS12
	if usePrecomputedSuites {
		hello.cipherSuites = defaultClientCipherSuitesReadOnly(hasTLS13, fips140tls.Required(), hasAESGCMHardwareSupport)
	} else if !tls13Only {
		preferenceOrder := cipherSuitesPreferenceOrder
		if !hasAESGCMHardwareSupport {
			preferenceOrder = cipherSuitesPreferenceOrderNoAES
		}
		configCipherSuites := config.cipherSuites()
		capSuites := len(configCipherSuites)
		if hasTLS13 {
			capSuites += len(defaultCipherSuitesTLS13)
		}
		hello.cipherSuites = make([]uint16, 0, capSuites)

		for _, suiteId := range preferenceOrder {
			suite := mutualCipherSuite(configCipherSuites, suiteId)
			if suite == nil {
				continue
			}
			// Don't advertise TLS 1.2-only cipher suites unless
			// we're attempting TLS 1.2.
			if maxVersion < VersionTLS12 && suite.flags&suiteTLS12 != 0 {
				continue
			}
			hello.cipherSuites = append(hello.cipherSuites, suiteId)
		}
	}

	// A random session ID is used to detect when the server accepted a ticket
	// and is resuming a session (see RFC 5077). In TLS 1.3, it's always set as
	// a compatibility measure (see RFC 8446, Section 4.1.2).
	//
	// The session ID is not set for QUIC connections (see RFC 9001, Section 8.4).
	if c.quic == nil {
		randBuf := make([]byte, 64)
		if _, err := io.ReadFull(config.rand(), randBuf); err != nil {
			return nil, nil, nil, nil, errors.New("tls: short read from Rand: " + err.Error())
		}
		hello.random = randBuf[:32:32]
		hello.sessionId = randBuf[32:64:64]
	} else {
		hello.random = make([]byte, 32)
		if _, err := io.ReadFull(config.rand(), hello.random); err != nil {
			return nil, nil, nil, nil, errors.New("tls: short read from Rand: " + err.Error())
		}
	}

	if maxVersion >= VersionTLS12 {
		hello.supportedSignatureAlgorithms = supportedSignatureAlgorithms()
	}
	if testingOnlyForceClientHelloSignatureAlgorithms != nil {
		hello.supportedSignatureAlgorithms = testingOnlyForceClientHelloSignatureAlgorithms
	}

	var keyShareKeys *keySharePrivateKeys
	var pooledKSBuf []byte
	var err error
	if len(hello.supportedVersions) > 0 && hello.supportedVersions[0] == VersionTLS13 {
		var tls13Suites []uint16
		if fips140tls.Required() {
			tls13Suites = defaultCipherSuitesTLS13FIPS
		} else if hasAESGCMHardwareSupport {
			tls13Suites = defaultCipherSuitesTLS13
		} else {
			tls13Suites = defaultCipherSuitesTLS13NoAES
		}
		if usePrecomputedSuites {
			// TLS 1.3 suites are already appended in precomputed slice.
		} else if tls13Only && (c.quic != nil || c.utls.sessionController == nil) {
			hello.cipherSuites = tls13Suites[:len(tls13Suites):len(tls13Suites)]
		} else {
			hello.cipherSuites = append(hello.cipherSuites, tls13Suites...)
		}

		if len(hello.supportedCurves) == 0 {
			return nil, nil, nil, nil, errors.New("tls: no supported elliptic curves for ECDHE")
		}
		curveID := hello.supportedCurves[0]
		if scratch != nil {
			keyShareKeys = &scratch.keyShareKeys
			*keyShareKeys = keySharePrivateKeys{curveID: curveID}
		} else {
			keyShareKeys = &keySharePrivateKeys{curveID: curveID}
		}
		// Note that if X25519MLKEM768 is supported, it will be first because
		// the preference order is fixed.
		if curveID == X25519MLKEM768 {
			keyShareKeys.ecdhe, err = generateECDHEKey(config.rand(), X25519)
			if err != nil {
				return nil, nil, nil, nil, err
			}
			var seed [mlkem.SeedSize]byte
			defer clear(seed[:])
			if _, err := io.ReadFull(config.rand(), seed[:]); err != nil {
				return nil, nil, nil, nil, err
			}
			keyShareKeys.mlkem, err = mlkem.NewDecapsulationKey768(seed[:])
			if err != nil {
				return nil, nil, nil, nil, err
			}
			mlkemEncapsulationKey := keyShareKeys.mlkem.EncapsulationKey().Bytes()
			x25519EphemeralKey := keyShareKeys.ecdhe.PublicKey().Bytes()
			var keyShareData []byte
			if poolKS {
				keyShareData = getBuf(mlkem.EncapsulationKeySize768 + x25519PublicKeySize)
				pooledKSBuf = keyShareData
			} else if c.utls.sessionController != nil && c.utls.sessionController.uconnRef != nil {
				keyShareData = c.utls.sessionController.uconnRef.acquireMLKEMKeyShareBuf()
			} else {
				keyShareData = make([]byte, mlkem.EncapsulationKeySize768+x25519PublicKeySize)
			}
			copy(keyShareData, mlkemEncapsulationKey)
			copy(keyShareData[mlkem.EncapsulationKeySize768:], x25519EphemeralKey)
			// If both X25519MLKEM768 and X25519 are supported, we send both key
			// shares (as a fallback) and we reuse the same X25519 ephemeral
			// key, as allowed by draft-ietf-tls-hybrid-design-09, Section 3.2.
			if slices.Contains(hello.supportedCurves, X25519) {
				if scratch != nil {
					hello.keyShares = scratch.keyShares[:2]
					hello.keyShares[0] = keyShare{group: X25519MLKEM768, data: keyShareData}
					hello.keyShares[1] = keyShare{group: X25519, data: keyShareData[mlkem.EncapsulationKeySize768:]}
				} else {
					hello.keyShares = []keyShare{
						{group: X25519MLKEM768, data: keyShareData},
						{group: X25519, data: keyShareData[mlkem.EncapsulationKeySize768:]},
					}
				}
			} else {
				if scratch != nil {
					hello.keyShares = scratch.keyShares[:1]
					hello.keyShares[0] = keyShare{group: X25519MLKEM768, data: keyShareData}
				} else {
					hello.keyShares = []keyShare{
						{group: X25519MLKEM768, data: keyShareData},
					}
				}
			}
		} else {
			if _, ok := curveForCurveID(curveID); !ok {
				return nil, nil, nil, nil, errors.New("tls: CurvePreferences includes unsupported curve")
			}
			keyShareKeys.ecdhe, err = generateECDHEKey(config.rand(), curveID)
			if err != nil {
				return nil, nil, nil, nil, err
			}
			if scratch != nil {
				hello.keyShares = scratch.keyShares[:1]
				hello.keyShares[0] = keyShare{group: curveID, data: keyShareKeys.ecdhe.PublicKey().Bytes()}
			} else {
				hello.keyShares = []keyShare{{group: curveID, data: keyShareKeys.ecdhe.PublicKey().Bytes()}}
			}
		}
	}

	if c.quic != nil {
		p, err := c.quicGetTransportParameters()
		if err != nil {
			if pooledKSBuf != nil {
				clear(pooledKSBuf[:cap(pooledKSBuf)])
				putBuf(pooledKSBuf)
			}
			return nil, nil, nil, nil, err
		}
		if p == nil {
			p = []byte{}
		}
		hello.quicTransportParameters = p
	}

	var ech *echClientContext
	if len(c.config.EncryptedClientHelloConfigList) > 0 {
		failECH := func(err error) (*clientHelloMsg, *keySharePrivateKeys, *echClientContext, []byte, error) {
			if pooledKSBuf != nil {
				clear(pooledKSBuf[:cap(pooledKSBuf)])
				putBuf(pooledKSBuf)
			}
			return nil, nil, nil, nil, err
		}
		if c.config.MinVersion != 0 && c.config.MinVersion < VersionTLS13 {
			return failECH(errors.New("tls: MinVersion must be >= VersionTLS13 if EncryptedClientHelloConfigList is populated"))
		}
		if c.config.MaxVersion != 0 && c.config.MaxVersion <= VersionTLS12 {
			return failECH(errors.New("tls: MaxVersion must be >= VersionTLS13 if EncryptedClientHelloConfigList is populated"))
		}
		echConfigs, err := parseECHConfigList(c.config.EncryptedClientHelloConfigList)
		if err != nil {
			return failECH(err)
		}
		echConfig := pickECHConfig(echConfigs)
		if echConfig == nil {
			return failECH(errors.New("tls: EncryptedClientHelloConfigList contains no valid configs"))
		}
		ech = &echClientContext{config: echConfig}
		hello.encryptedClientHello = []byte{1} // indicate inner hello
		// We need to explicitly set these 1.2 fields to nil, as we do not
		// marshal them when encoding the inner hello, otherwise transcripts
		// will later mismatch.
		hello.supportedPoints = nil
		hello.ticketSupported = false
		hello.secureRenegotiationSupported = false
		hello.extendedMasterSecret = false

		echPK, err := hpke.ParseHPKEPublicKey(ech.config.KemID, ech.config.PublicKey)
		if err != nil {
			return failECH(err)
		}
		suite, err := pickECHCipherSuite(ech.config.SymmetricCipherSuite)
		if err != nil {
			return failECH(err)
		}
		ech.kdfID, ech.aeadID = suite.KDFID, suite.AEADID
		var infoBuf [256]byte
		info := append(infoBuf[:0], "tls ech\x00"...)
		info = append(info, ech.config.raw...)
		ech.encapsulatedKey, ech.hpkeContext, err = hpke.SetupSender(ech.config.KemID, suite.KDFID, suite.AEADID, echPK, info)
		if err != nil {
			return failECH(err)
		}
	}

	return hello, keyShareKeys, ech, pooledKSBuf, nil
}

type echClientContext struct {
	config           *echConfig
	hpkeContext      *hpke.Sender
	encapsulatedKey  []byte
	innerHello       *clientHelloMsg
	innerTranscript  hash.Hash
	kdfID            uint16
	aeadID           uint16
	echRejected      bool
	retryConfigs     []byte
	outerECHPayload  []byte
	encodedInner     []byte
	encodedInnerPool []byte
}

func (ech *echClientContext) releaseEncodedInner() {
	if ech == nil {
		return
	}
	clear(ech.encodedInner)
	ech.encodedInner = nil
	if ech.encodedInnerPool != nil {
		clear(ech.encodedInnerPool[:cap(ech.encodedInnerPool)])
		putBuf(ech.encodedInnerPool)
		ech.encodedInnerPool = nil
	}
}

func (c *Conn) clientHandshake(ctx context.Context) (err error) {
	if c.config == nil {
		c.config = defaultConfig()
	}

	// This may be a renegotiation handshake, in which case some fields
	// need to be reset.
	c.didResume = false

	var scratch *privateHelloScratch
	if c.quic != nil || c.utls.sessionController == nil {
		if v := privateHelloScratchPool.Get(); v != nil {
			scratch = v.(*privateHelloScratch)
		} else {
			scratch = &privateHelloScratch{}
		}
		defer func() {
			*scratch = privateHelloScratch{}
			privateHelloScratchPool.Put(scratch)
		}()
	}

	hello, keyShareKeys, ech, ksBuf, err := c.makeClientHelloWithScratch(true, scratch)
	if err != nil {
		return err
	}
	if ksBuf != nil {
		defer func() {
			clear(ksBuf[:cap(ksBuf)])
			putBuf(ksBuf)
		}()
	}

	session, earlySecret, binderKey, err := c.loadSession(hello)
	if err != nil {
		return err
	}
	if session != nil {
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

	if ech != nil {
		// Split hello into inner and outer
		ech.innerHello = hello.clone()

		// Overwrite the server name in the outer hello with the public facing
		// name, and strip inner PSK / early_data from the outer hello per
		// RFC 9849 §6.1 so inner tickets are not leaked or mis-verified on
		// ECH rejection.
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

	var earlyTranscript hash.Hash
	var earlySuite *cipherSuiteTLS13
	if hello.earlyData {
		earlySuite = cipherSuiteTLS13ByID(session.cipherSuite)
		earlyTranscript = PooledHashNew(earlySuite.hash)
		defer PooledHashPut(earlyTranscript)
	}

	// Marshal ClientHello once into a pooled buffer so writeHandshakeRecord
	// and TLS 1.3 transcriptMsg reuse the exact same bytes (cleared on HRR).
	if hello.original == nil {
		helloBuf := getBuf(hello.marshaledSize())
		b := cryptobyte.GetFixedBuilder(helloBuf[:0])
		marshalErr := hello.marshalTo(b)
		var raw []byte
		var bytesErr error
		if marshalErr == nil {
			raw, bytesErr = b.Bytes()
		}
		cryptobyte.PutBuilder(b)
		if marshalErr == nil && bytesErr == nil {
			hello.original = raw
			defer func() {
				hello.original = nil
				putBuf(helloBuf)
			}()
		} else {
			putBuf(helloBuf)
		}
	}
	if _, err := c.writeHandshakeRecord(hello, earlyTranscript); err != nil {
		return err
	}

	if earlyTranscript != nil {
		earlyTrafficSecret := earlySecret.ClientEarlyTrafficSecret(earlyTranscript)
		c.quicSetWriteSecret(QUICEncryptionLevelEarly, earlySuite.id, earlyTrafficSecret)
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

	if c.vers == VersionTLS13 {
		hs := &clientHandshakeStateTLS13{
			c:            c,
			ctx:          ctx,
			serverHello:  serverHello,
			hello:        hello,
			keyShareKeys: keyShareKeys,
			session:      session,
			earlySecret:  earlySecret,
			binderKey:    binderKey,
			echContext:   ech,
		}
		return hs.handshake()
	}

	hs := &clientHandshakeState{
		c:           c,
		ctx:         ctx,
		serverHello: serverHello,
		hello:       hello,
		session:     session,
	}
	return hs.handshake()
}

func (c *Conn) loadSession(hello *clientHelloMsg) (
	session *SessionState, earlySecret *tls13.EarlySecret, binderKey []byte, err error) {
	// [UTLS SECTION START]
	if c.utls.sessionController != nil {
		c.utls.sessionController.onEnterLoadSessionCheck()
		defer c.utls.sessionController.onLoadSessionReturn()
	}
	// [UTLS SECTION END]
	sessionCache := c.effectiveClientSessionCache()
	if c.config.SessionTicketsDisabled || sessionCache == nil {
		return nil, nil, nil, nil
	}

	echInner := bytes.Equal(hello.encryptedClientHello, []byte{1})

	// ticketSupported is a TLS 1.2 extension (as TLS 1.3 replaced tickets with PSK
	// identities) and ECH requires and forces TLS 1.3.
	hello.ticketSupported = true && !echInner

	if len(hello.supportedVersions) > 0 && hello.supportedVersions[0] == VersionTLS13 {
		// Require DHE on resumption as it guarantees forward secrecy against
		// compromise of the session ticket key. See RFC 8446, Section 4.2.9.
		if c.quic != nil || c.utls.sessionController == nil {
			hello.pskModes = defaultPSKModes
		} else {
			hello.pskModes = []uint8{pskModeDHE}
		}
	}

	// Session resumption is not allowed if renegotiating because
	// renegotiation is primarily used to allow a client to send a client
	// certificate, which would be skipped if session resumption occurred.
	if c.handshakes != 0 {
		return nil, nil, nil, nil
	}

	// Try to resume a previously negotiated TLS session, if available.
	cacheKey := c.clientSessionCacheKey()
	if cacheKey == "" {
		return nil, nil, nil, nil
	}
	cs, ok := sessionCache.Get(cacheKey)
	if !ok || cs == nil || cs.session == nil {
		return nil, nil, nil, nil
	}
	session = cs.session

	// Check that version used for the previous session is still valid.
	versOk := false
	for _, v := range hello.supportedVersions {
		if v == session.version {
			versOk = true
			break
		}
	}
	if !versOk {
		return nil, nil, nil, nil
	}

	// Check that the cached server certificate is not expired, and that it's
	// valid for the ServerName. This should be ensured by the cache key, but
	// protect the application from a faulty ClientSessionCache implementation.
	// [UTLS SECTION START]
	if !c.config.InsecureSkipTimeVerify {
		if len(session.peerCertificates) == 0 {
			return nil, nil, nil, nil
		}
		if c.config.time().After(session.peerCertificates[0].NotAfter) {
			// Expired certificate, delete the entry.
			sessionCache.Put(cacheKey, nil)
			return nil, nil, nil, nil
		}
	}
	// [UTLS SECTION END]
	if !c.config.InsecureSkipVerify {
		if len(session.verifiedChains) == 0 || len(session.peerCertificates) == 0 {
			// The original connection had InsecureSkipVerify, while this doesn't.
			return nil, nil, nil, nil
		}
		// [UTLS SECTION START]
		var dnsName string
		if len(c.config.InsecureServerNameToVerify) == 0 {
			dnsName = c.effectiveServerName()
		} else if c.config.InsecureServerNameToVerify != "*" {
			dnsName = c.config.InsecureServerNameToVerify
		}
		if len(dnsName) > 0 {
			if err := session.peerCertificates[0].VerifyHostname(dnsName); err != nil {
				return nil, nil, nil, nil
			}
		}
		// [UTLS SECTION END]
	}

	if session.version != VersionTLS13 {
		// In TLS 1.2 the cipher suite must match the resumed session. Ensure we
		// are still offering it.
		if mutualCipherSuite(hello.cipherSuites, session.cipherSuite) == nil {
			return nil, nil, nil, nil
		}

		hello.sessionTicket = session.ticket
		return
	}

	// Check that the session ticket is not expired.
	if c.config.time().After(time.Unix(int64(session.useBy), 0)) {
		sessionCache.Put(cacheKey, nil)
		return nil, nil, nil, nil
	}

	// [UTLS SECTION START]
	// Browser presets without a PreSharedKeyExtension (and with
	// skipResumptionOnNilExtension enabled) cannot carry a TLS 1.3 PSK; skip
	// EarlySecret/binderKey derivation and pskIdentities/pskBinders allocations.
	if sc := c.utls.sessionController; sc != nil && !sc.shouldLoadSessionWriteBinders() &&
		sc.pskExtension == nil && sc.uconnRef != nil && sc.uconnRef.skipResumptionOnNilExtension {
		return nil, nil, nil, nil
	}
	// [UTLS SECTION END]

	// In TLS 1.3 the KDF hash must match the resumed session. Ensure we
	// offer at least one cipher suite with that hash.
	cipherSuite := cipherSuiteTLS13ByID(session.cipherSuite)
	if cipherSuite == nil {
		return nil, nil, nil, nil
	}
	cipherSuiteOk := false
	for _, offeredID := range hello.cipherSuites {
		offeredSuite := cipherSuiteTLS13ByID(offeredID)
		if offeredSuite != nil && offeredSuite.hash == cipherSuite.hash {
			cipherSuiteOk = true
			break
		}
	}
	if !cipherSuiteOk {
		return nil, nil, nil, nil
	}

	if c.quic != nil {
		isBuildByUtls := c.utls.sessionController != nil && !c.utls.sessionController.shouldLoadSessionWriteBinders()
		if c.quic.enableSessionEvents {
			resumeSession := session
			if (echInner || isBuildByUtls) && session.EarlyData {
				// Neither ECH inner hellos nor BuildByUtls presets advertise
				// early_data, so do not signal 0-RTT early data to QUIC.
				sCopy := *session
				sCopy.EarlyData = false
				resumeSession = &sCopy
			}
			if err := c.quicResumeSession(resumeSession); err != nil {
				return nil, nil, nil, err
			}
		}

		// For 0-RTT, the cipher suite has to match exactly, and we need to be
		// offering the same ALPN. Disable 0-RTT on ECH inner hellos and on
		// BuildByUtls ClientHellos (which do not marshal early_data).
		if !echInner && !isBuildByUtls && session.EarlyData && mutualCipherSuiteTLS13(hello.cipherSuites, session.cipherSuite) != nil {
			for _, alpn := range hello.alpnProtocols {
				if alpn == session.alpnProtocol {
					hello.earlyData = true
					break
				}
			}
		}
	}

	// Set the pre_shared_key extension. See RFC 8446, Section 4.2.11.1.
	ticketAge := c.config.time().Sub(time.Unix(int64(session.createdAt), 0))
	identity := pskIdentity{
		label:               session.ticket,
		obfuscatedTicketAge: uint32(ticketAge/time.Millisecond) + session.ageAdd,
	}
	hello.pskIdentities = []pskIdentity{identity}
	hello.pskBinders = [][]byte{make([]byte, cipherSuite.hash.Size())}

	// Compute the PSK binders. See RFC 8446, Section 4.2.11.2.
	earlySecret = tls13.NewEarlySecret(cipherSuite.hash, session.secret)
	binderKey = earlySecret.ResumptionBinderKey()
	// [UTLS SECTION START]
	if c.utls.sessionController != nil && !c.utls.sessionController.shouldLoadSessionWriteBinders() {
		return
	}
	// [UTLS SECTION END]
	transcript := PooledHashNew(cipherSuite.hash)
	defer PooledHashPut(transcript)
	if err := computeAndUpdatePSK(hello, binderKey, transcript, cipherSuite.hash); err != nil {
		return nil, nil, nil, err
	}

	return
}

func (c *Conn) pickTLSVersion(serverHello *serverHelloMsg) error {
	peerVersion := serverHello.vers
	if serverHello.supportedVersion != 0 {
		peerVersion = serverHello.supportedVersion
	}

	var vers uint16
	var ok bool
	for _, v := range supportedVersions {
		if v == peerVersion && c.isEffectiveVersionSupported(roleClient, v) {
			vers, ok = v, true
			break
		}
	}
	if !ok {
		c.sendAlert(alertProtocolVersion)
		return fmt.Errorf("tls: server selected unsupported protocol version %x", peerVersion)
	}

	c.vers = vers
	c.haveVers = true
	c.in.version = vers
	c.out.version = vers

	return nil
}

// Does the handshake, either a full one or resumes old session. Requires hs.c,
// hs.hello, hs.serverHello, and, optionally, hs.session to be set.
func (hs *clientHandshakeState) handshake() error {
	c := hs.c

	isResume, err := hs.processServerHello()
	if err != nil {
		return err
	}

	if hs.uconn == nil {
		hs.finishedHash = newPooledFinishedHash(c.vers, hs.suite)
		defer hs.finishedHash.release()
	} else {
		hs.finishedHash = newFinishedHash(c.vers, hs.suite)
	}

	// No signatures of the handshake are needed in a resumption.
	// Otherwise, in a full handshake, if we don't have any certificates
	// configured then we will never send a CertificateVerify message and
	// thus no signatures are needed in that case either.
	if isResume || (len(c.config.Certificates) == 0 && c.config.GetClientCertificate == nil) {
		hs.finishedHash.discardHandshakeBuffer()
	}

	if err := transcriptMsg(hs.hello, &hs.finishedHash); err != nil {
		return err
	}
	if err := transcriptMsg(hs.serverHello, &hs.finishedHash); err != nil {
		return err
	}

	c.setBuffering(true)
	c.didResume = isResume
	if isResume {
		if err := hs.establishKeys(); err != nil {
			return err
		}
		if err := hs.readSessionTicket(); err != nil {
			return err
		}
		if err := hs.readFinished(c.serverFinished[:]); err != nil {
			return err
		}
		c.clientFinishedIsFirst = false
		// Make sure the connection is still being verified whether or not this
		// is a resumption. Resumptions currently don't reverify certificates so
		// they don't call verifyServerCertificate. See Issue 31641.
		if c.config.VerifyConnection != nil {
			if err := c.config.VerifyConnection(c.connectionStateLocked()); err != nil {
				c.sendAlert(alertBadCertificate)
				return err
			}
		}
		if err := hs.sendFinished(c.clientFinished[:]); err != nil {
			return err
		}
		if _, err := c.flush(); err != nil {
			return err
		}
	} else {
		if err := hs.doFullHandshake(); err != nil {
			return err
		}
		if err := hs.establishKeys(); err != nil {
			return err
		}
		if err := hs.sendFinished(c.clientFinished[:]); err != nil {
			return err
		}
		if _, err := c.flush(); err != nil {
			return err
		}
		c.clientFinishedIsFirst = true
		if err := hs.readSessionTicket(); err != nil {
			return err
		}
		if err := hs.readFinished(c.serverFinished[:]); err != nil {
			return err
		}
	}
	if err := hs.saveSessionTicket(); err != nil {
		return err
	}

	c.ekm = ekmFromMasterSecret(c.vers, hs.suite, hs.masterSecret, hs.hello.random, hs.serverHello.random)
	c.isHandshakeComplete.Store(true)

	return nil
}

func (hs *clientHandshakeState) pickCipherSuite() error {
	if hs.suite = mutualCipherSuite(hs.hello.cipherSuites, hs.serverHello.cipherSuite); hs.suite == nil {
		hs.c.sendAlert(alertHandshakeFailure)
		return errors.New("tls: server chose an unconfigured cipher suite")
	}

	// [UTLS SECTION START]
	// if hs.c.config.CipherSuites == nil && !fips140tls.Required() && rsaKexCiphers[hs.suite.id] {
	// 	tlsrsakex.Value() // ensure godebug is initialized
	// 	tlsrsakex.IncNonDefault()
	// }
	// if hs.c.config.CipherSuites == nil && !fips140tls.Required() && tdesCiphers[hs.suite.id] {
	// 	tls3des.Value() // ensure godebug is initialized
	// 	tls3des.IncNonDefault()
	// }
	// [UTLS SECTION END]

	hs.c.cipherSuite = hs.suite.id
	return nil
}

func (hs *clientHandshakeState) doFullHandshake() error {
	c := hs.c

	msg, err := c.readHandshake(&hs.finishedHash)
	if err != nil {
		return err
	}
	certMsg, ok := msg.(*certificateMsg)
	if !ok || len(certMsg.certificates) == 0 {
		c.sendAlert(alertUnexpectedMessage)
		return unexpectedMessageError(certMsg, msg)
	}

	msg, err = c.readHandshake(&hs.finishedHash)
	if err != nil {
		return err
	}

	cs, ok := msg.(*certificateStatusMsg)
	if ok {
		// RFC4366 on Certificate Status Request:
		// The server MAY return a "certificate_status" message.

		if !hs.serverHello.ocspStapling {
			// If a server returns a "CertificateStatus" message, then the
			// server MUST have included an extension of type "status_request"
			// with empty "extension_data" in the extended server hello.

			c.sendAlert(alertUnexpectedMessage)
			return errors.New("tls: received unexpected CertificateStatus message")
		}

		c.ocspResponse = cs.response

		msg, err = c.readHandshake(&hs.finishedHash)
		if err != nil {
			return err
		}
	}

	if c.handshakes == 0 {
		// If this is the first handshake on a connection, process and
		// (optionally) verify the server's certificates.
		if err := c.verifyServerCertificate(certMsg.certificates); err != nil {
			return err
		}
	} else {
		// This is a renegotiation handshake. We require that the
		// server's identity (i.e. leaf certificate) is unchanged and
		// thus any previous trust decision is still valid.
		//
		// See https://mitls.org/pages/attacks/3SHAKE for the
		// motivation behind this requirement.
		if !bytes.Equal(c.peerCertificates[0].Raw, certMsg.certificates[0]) {
			c.sendAlert(alertBadCertificate)
			return errors.New("tls: server's identity changed during renegotiation")
		}
	}

	keyAgreement := hs.suite.ka(c.vers)

	skx, ok := msg.(*serverKeyExchangeMsg)
	if ok {
		err = keyAgreement.processServerKeyExchange(c.config, hs.hello, hs.serverHello, c.peerCertificates[0], skx)
		if err != nil {
			c.sendAlert(alertIllegalParameter)
			return err
		}
		if len(skx.key) >= 3 && skx.key[0] == 3 /* named curve */ {
			c.curveID = CurveID(byteorder.BEUint16(skx.key[1:]))
		}

		msg, err = c.readHandshake(&hs.finishedHash)
		if err != nil {
			return err
		}
	}

	var chainToSend *Certificate
	var certRequested bool
	certReq, ok := msg.(*certificateRequestMsg)
	if ok {
		certRequested = true

		cri := certificateRequestInfoFromMsg(hs.ctx, c.vers, certReq)
		if chainToSend, err = c.getClientCertificate(cri); err != nil {
			c.sendAlert(alertInternalError)
			return err
		}

		msg, err = c.readHandshake(&hs.finishedHash)
		if err != nil {
			return err
		}
	}

	shd, ok := msg.(*serverHelloDoneMsg)
	if !ok {
		c.sendAlert(alertUnexpectedMessage)
		return unexpectedMessageError(shd, msg)
	}

	// If the server requested a certificate then we have to send a
	// Certificate message, even if it's empty because we don't have a
	// certificate to send.
	if certRequested {
		certMsg = new(certificateMsg)
		certMsg.certificates = chainToSend.Certificate
		if _, err := hs.c.writeHandshakeRecord(certMsg, &hs.finishedHash); err != nil {
			return err
		}
	}

	preMasterSecret, ckx, err := keyAgreement.generateClientKeyExchange(c.config, hs.hello, c.peerCertificates[0])
	if err != nil {
		c.sendAlert(alertInternalError)
		return err
	}
	defer clear(preMasterSecret)
	if ckx != nil {
		if _, err := hs.c.writeHandshakeRecord(ckx, &hs.finishedHash); err != nil {
			return err
		}
	}

	if hs.serverHello.extendedMasterSecret {
		c.extMasterSecret = true
		sumBuf := digest64Pool.Get().(*[64]byte)
		sum := hs.finishedHash.appendSum(sumBuf[:0])
		hs.masterSecret = extMasterFromPreMasterSecret(c.vers, hs.suite, preMasterSecret, sum)
		digest64Pool.Put(sumBuf)
	} else {
		hs.masterSecret = masterFromPreMasterSecret(c.vers, hs.suite, preMasterSecret,
			hs.hello.random, hs.serverHello.random)
	}
	if err := c.config.writeKeyLog(keyLogLabelTLS12, hs.hello.random, hs.masterSecret); err != nil {
		c.sendAlert(alertInternalError)
		return errors.New("tls: failed to write to key log: " + err.Error())
	}

	if chainToSend != nil && len(chainToSend.Certificate) > 0 {
		certVerify := &certificateVerifyMsg{}

		key, ok := chainToSend.PrivateKey.(crypto.Signer)
		if !ok {
			c.sendAlert(alertInternalError)
			return fmt.Errorf("tls: client certificate private key of type %T does not implement crypto.Signer", chainToSend.PrivateKey)
		}

		var sigType uint8
		var sigHash crypto.Hash
		if c.vers >= VersionTLS12 {
			signatureAlgorithm, err := selectSignatureScheme(c.vers, chainToSend, certReq.supportedSignatureAlgorithms)
			if err != nil {
				c.sendAlert(alertIllegalParameter)
				return err
			}
			sigType, sigHash, err = typeAndHashFromSignatureScheme(signatureAlgorithm)
			if err != nil {
				return c.sendAlert(alertInternalError)
			}
			certVerify.hasSignatureAlgorithm = true
			certVerify.signatureAlgorithm = signatureAlgorithm
		} else {
			sigType, sigHash, err = legacyTypeAndHashFromPublicKey(key.Public())
			if err != nil {
				c.sendAlert(alertIllegalParameter)
				return err
			}
		}

		signed := hs.finishedHash.hashForClientCertificate(sigType, sigHash)
		signOpts := crypto.SignerOpts(sigHash)
		if sigType == signatureRSAPSS {
			signOpts = pssOptionsForHash(sigHash)
		}
		certVerify.signature, err = key.Sign(c.config.rand(), signed, signOpts)
		if err != nil {
			c.sendAlert(alertInternalError)
			return err
		}

		if _, err := hs.c.writeHandshakeRecord(certVerify, &hs.finishedHash); err != nil {
			return err
		}
	}

	hs.finishedHash.discardHandshakeBuffer()

	return nil
}

func (hs *clientHandshakeState) establishKeys() error {
	if hs.suite.cipher == nil {
		switch hs.suite.id {
		case TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
			TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
			TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
			TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
			TLS_RSA_WITH_AES_128_GCM_SHA256,
			TLS_RSA_WITH_AES_256_GCM_SHA384,
			TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305,
			TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305:
			return hs.establishAEADKeys()
		}
	}
	c := hs.c

	var keyBuf [192]byte
	defer clear(keyBuf[:])
	clientMAC, serverMAC, clientKey, serverKey, clientIV, serverIV :=
		keysFromMasterSecretInto(keyBuf[:], c.vers, hs.suite, hs.masterSecret, hs.hello.random, hs.serverHello.random, hs.suite.macLen, hs.suite.keyLen, hs.suite.ivLen)
	var clientCipher, serverCipher any
	var clientHash, serverHash hash.Hash
	if hs.suite.cipher != nil {
		clientCipher = hs.suite.cipher(clientKey, clientIV, false /* not for reading */)
		clientHash = hs.suite.mac(clientMAC)
		serverCipher = hs.suite.cipher(serverKey, serverIV, true /* for reading */)
		serverHash = hs.suite.mac(serverMAC)
	} else {
		clientCipher = hs.suite.aead(clientKey, clientIV)
		serverCipher = hs.suite.aead(serverKey, serverIV)
	}

	c.in.prepareCipherSpec(c.vers, serverCipher, serverHash)
	c.out.prepareCipherSpec(c.vers, clientCipher, clientHash)
	return nil
}

// establishAEADKeys handles the standard TLS 1.2 AEAD suites via concrete
// constructors so keyBuf stays on the stack instead of escaping through the
// indirect hs.suite.aead function pointer.
func (hs *clientHandshakeState) establishAEADKeys() error {
	c := hs.c
	var keyBuf [96]byte
	defer clear(keyBuf[:])
	_, _, clientKey, serverKey, clientIV, serverIV :=
		keysFromMasterSecretInto(keyBuf[:], c.vers, hs.suite, hs.masterSecret, hs.hello.random, hs.serverHello.random, 0, hs.suite.keyLen, hs.suite.ivLen)
	var clientCipher, serverCipher aead
	if hs.suite.id == TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305 || hs.suite.id == TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305 {
		clientCipher = aeadChaCha20Poly1305(clientKey, clientIV)
		serverCipher = aeadChaCha20Poly1305(serverKey, serverIV)
	} else {
		clientCipher = aeadAESGCM(clientKey, clientIV)
		serverCipher = aeadAESGCM(serverKey, serverIV)
	}
	c.in.prepareCipherSpec(c.vers, serverCipher, nil)
	c.out.prepareCipherSpec(c.vers, clientCipher, nil)
	return nil
}

func (hs *clientHandshakeState) serverResumedSession() bool {
	// If the server responded with the same sessionId then it means the
	// sessionTicket is being used to resume a TLS session.
	return hs.session != nil && hs.hello.sessionId != nil &&
		bytes.Equal(hs.serverHello.sessionId, hs.hello.sessionId)
}

func (hs *clientHandshakeState) processServerHello() (bool, error) {
	c := hs.c

	if err := hs.pickCipherSuite(); err != nil {
		return false, err
	}

	if hs.serverHello.compressionMethod != compressionNone {
		c.sendAlert(alertUnexpectedMessage)
		return false, errors.New("tls: server selected unsupported compression format")
	}

	if c.handshakes == 0 && hs.serverHello.secureRenegotiationSupported {
		c.secureRenegotiation = true
		if len(hs.serverHello.secureRenegotiation) != 0 {
			c.sendAlert(alertHandshakeFailure)
			return false, errors.New("tls: initial handshake had non-empty renegotiation extension")
		}
	}

	if c.handshakes > 0 && c.secureRenegotiation {
		var expectedSecureRenegotiation [24]byte
		copy(expectedSecureRenegotiation[:], c.clientFinished[:])
		copy(expectedSecureRenegotiation[12:], c.serverFinished[:])
		if !bytes.Equal(hs.serverHello.secureRenegotiation, expectedSecureRenegotiation[:]) {
			c.sendAlert(alertHandshakeFailure)
			return false, errors.New("tls: incorrect renegotiation extension contents")
		}
	}

	if err := checkALPN(hs.hello.alpnProtocols, hs.serverHello.alpnProtocol, false); err != nil {
		c.sendAlert(alertUnsupportedExtension)
		return false, err
	}
	c.clientProtocol = hs.serverHello.alpnProtocol

	c.scts = hs.serverHello.scts

	if !hs.serverResumedSession() {
		return false, nil
	}

	if hs.session.version != c.vers {
		c.sendAlert(alertHandshakeFailure)
		return false, errors.New("tls: server resumed a session with a different version")
	}

	if hs.session.cipherSuite != hs.suite.id {
		c.sendAlert(alertHandshakeFailure)
		return false, errors.New("tls: server resumed a session with a different cipher suite")
	}

	// RFC 7627, Section 5.3
	if hs.session.extMasterSecret != hs.serverHello.extendedMasterSecret {
		c.sendAlert(alertHandshakeFailure)
		return false, errors.New("tls: server resumed a session with a different EMS extension")
	}

	// Restore master secret and certificates from previous state
	hs.masterSecret = hs.session.secret
	c.extMasterSecret = hs.session.extMasterSecret
	c.peerCertificates = hs.session.peerCertificates
	c.activeCertHandles = hs.session.activeCertHandles
	c.verifiedChains = hs.session.verifiedChains
	c.ocspResponse = hs.session.ocspResponse
	// Let the ServerHello SCTs override the session SCTs from the original
	// connection, if any are provided
	if len(c.scts) == 0 && len(hs.session.scts) != 0 {
		c.scts = hs.session.scts
	}

	return true, nil
}

// checkALPN ensure that the server's choice of ALPN protocol is compatible with
// the protocols that we advertised in the ClientHello.
func checkALPN(clientProtos []string, serverProto string, quic bool) error {
	if serverProto == "" {
		if quic && len(clientProtos) > 0 {
			// RFC 9001, Section 8.1
			return errors.New("tls: server did not select an ALPN protocol")
		}
		return nil
	}
	if len(clientProtos) == 0 {
		return errors.New("tls: server advertised unrequested ALPN extension")
	}
	for _, proto := range clientProtos {
		if proto == serverProto {
			return nil
		}
	}
	return errors.New("tls: server selected unadvertised ALPN protocol")
}

func (hs *clientHandshakeState) readFinished(out []byte) error {
	c := hs.c

	if err := c.readChangeCipherSpec(); err != nil {
		return err
	}

	// finishedMsg is included in the transcript, but not until after we
	// check the client version, since the state before this message was
	// sent is used during verification.
	msg, err := c.readHandshake(nil)
	if err != nil {
		return err
	}
	serverFinished, ok := msg.(*finishedMsg)
	if !ok {
		c.sendAlert(alertUnexpectedMessage)
		return unexpectedMessageError(serverFinished, msg)
	}

	var verifyBuf [finishedVerifyLength]byte
	verify := hs.finishedHash.serverSumInto(verifyBuf[:], hs.masterSecret)
	if len(verify) != len(serverFinished.verifyData) ||
		subtle.ConstantTimeCompare(verify, serverFinished.verifyData) != 1 {
		c.sendAlert(alertHandshakeFailure)
		return errors.New("tls: server's Finished message was incorrect")
	}

	if err := transcriptMsg(serverFinished, &hs.finishedHash); err != nil {
		return err
	}

	copy(out, verify)
	return nil
}

func (hs *clientHandshakeState) readSessionTicket() error {
	if !hs.serverHello.ticketSupported {
		return nil
	}
	c := hs.c

	if !hs.hello.ticketSupported {
		c.sendAlert(alertIllegalParameter)
		return errors.New("tls: server sent unrequested session ticket")
	}

	msg, err := c.readHandshake(&hs.finishedHash)
	if err != nil {
		return err
	}
	sessionTicketMsg, ok := msg.(*newSessionTicketMsg)
	if !ok {
		c.sendAlert(alertUnexpectedMessage)
		return unexpectedMessageError(sessionTicketMsg, msg)
	}

	hs.ticket = sessionTicketMsg.ticket
	return nil
}

func (hs *clientHandshakeState) saveSessionTicket() error {
	if hs.ticket == nil {
		return nil
	}
	c := hs.c

	cacheKey := c.clientSessionCacheKey()
	if cacheKey == "" {
		return nil
	}

	session := c.sessionState()
	session.secret = hs.masterSecret
	session.ticket = hs.ticket

	cs := &ClientSessionState{session: session}
	// [UTLS BEGIN]
	if cache := c.effectiveClientSessionCache(); cache != nil { // skip saving session if cache is nil
		cache.Put(cacheKey, cs)
	}
	// [UTLS END]
	return nil
}

func (hs *clientHandshakeState) sendFinished(out []byte) error {
	c := hs.c

	if err := c.writeChangeCipherRecord(); err != nil {
		return err
	}

	var verifyBuf [finishedVerifyLength]byte
	verifyData := hs.finishedHash.clientSumInto(verifyBuf[:], hs.masterSecret)
	if _, err := hs.c.writeFinishedRecord(verifyData, &hs.finishedHash); err != nil {
		return err
	}
	copy(out, verifyData)
	return nil
}

// defaultMaxRSAKeySize is the maximum RSA key size in bits that we are willing
// to verify the signatures of during a TLS handshake.
const defaultMaxRSAKeySize = 8192

// var tlsmaxrsasize = godebug.New("tlsmaxrsasize") // [uTLS] unused

func checkKeySize(n int) (max int, ok bool) {
	// [uTLS SECTION START]
	// Disable the unsupported godebug package
	// if v := tlsmaxrsasize.Value(); v != "" {
	// 	if max, err := strconv.Atoi(v); err == nil {
	// 		if (n <= max) != (n <= defaultMaxRSAKeySize) {
	// 			tlsmaxrsasize.IncNonDefault()
	// 		}
	// 		return max, n <= max
	// 	}
	// }
	// [uTLS SECTION END]
	return defaultMaxRSAKeySize, n <= defaultMaxRSAKeySize
}

// verifyServerCertificate parses and verifies the provided chain, setting
// c.verifiedChains and c.peerCertificates or sending the appropriate alert.
func (c *Conn) verifyServerCertificate(certificates [][]byte) error {
	skipCertCache := c.config.InsecureSkipVerify && c.config.SessionTicketsDisabled
	var handles *certHandles
	committed := false
	var certs []*x509.Certificate
	if skipCertCache {
		// Unverified connections without session tickets (e.g. REALITY, which
		// sends a fresh ephemeral Ed25519 cert per handshake) never hit
		// globalCertCache and never share activeCertHandles with a SessionState,
		// so skip cache locks, map churn, and finalizer registration.
		certs = make([]*x509.Certificate, len(certificates))
		for i, asn1Data := range certificates {
			cert, err := x509.ParseCertificate(bytes.Clone(asn1Data))
			if err != nil {
				c.sendAlert(alertBadCertificate)
				return errors.New("tls: failed to parse certificate from server: " + err.Error())
			}
			if cert.PublicKeyAlgorithm == x509.RSA {
				n := cert.PublicKey.(*rsa.PublicKey).N.BitLen()
				if max, ok := checkKeySize(n); !ok {
					c.sendAlert(alertBadCertificate)
					return fmt.Errorf("tls: server sent certificate containing RSA key larger than %d bits", max)
				}
			}
			certs[i] = cert
		}
	} else {
		handles = globalCertCache.newCertHandles()
		defer func() {
			if !committed {
				handles.release()
				runtime.SetFinalizer(handles, nil)
			}
		}()
		if len(certificates) <= len(handles.certsBuf) {
			certs = handles.certsBuf[:len(certificates)]
		} else {
			certs = make([]*x509.Certificate, len(certificates))
		}
		for i, asn1Data := range certificates {
			cert, err := globalCertCache.newCert(asn1Data)
			if err != nil {
				c.sendAlert(alertBadCertificate)
				return errors.New("tls: failed to parse certificate from server: " + err.Error())
			}
			handles.addOwned(cert)
			if cert.cert.PublicKeyAlgorithm == x509.RSA {
				n := cert.cert.PublicKey.(*rsa.PublicKey).N.BitLen()
				if max, ok := checkKeySize(n); !ok {
					c.sendAlert(alertBadCertificate)
					return fmt.Errorf("tls: server sent certificate containing RSA key larger than %d bits", max)
				}
			}
			certs[i] = cert.cert
		}
	}

	c.peerCertificates = certs

	echRejected := len(c.config.EncryptedClientHelloConfigList) > 0 && !c.echAccepted
	if echRejected {
		if c.config.EncryptedClientHelloRejectionVerify != nil {
			if err := c.config.EncryptedClientHelloRejectionVerify(c.connectionStateLocked()); err != nil {
				c.sendAlert(alertBadCertificate)
				return err
			}
		} else {
			opts := x509.VerifyOptions{
				Roots:       c.config.RootCAs,
				CurrentTime: c.config.time(),
				DNSName:     c.serverName,
			}

			// [UTLS SECTION START]
			if c.config.InsecureSkipTimeVerify {
				opts.CurrentTime = certs[0].NotAfter
			}
			// Do not apply InsecureServerNameToVerify on ECH rejection: the
			// server certificate MUST authenticate the ECH PublicName
			// (c.serverName) before trusting RetryConfigList.
			// [UTLS SECTION END]

			if len(certs) > 1 {
				opts.Intermediates = x509.NewCertPool()
				for _, cert := range certs[1:] {
					opts.Intermediates.AddCert(cert)
				}
			}
			chains, err := certs[0].Verify(opts)
			if err != nil {
				c.sendAlert(alertBadCertificate)
				return &CertificateVerificationError{UnverifiedCertificates: certs, Err: err}
			}

			c.verifiedChains, err = fipsAllowedChains(chains)
			if err != nil {
				c.sendAlert(alertBadCertificate)
				return &CertificateVerificationError{UnverifiedCertificates: certs, Err: err}
			}
		}
	} else if !c.config.InsecureSkipVerify {
		// [UTLS SECTION START]
		opts := x509.VerifyOptions{
			Roots:       c.config.RootCAs,
			CurrentTime: c.config.time(),
			// DNSName:       c.serverName, // [uTLS]
		}

		if c.config.InsecureSkipTimeVerify {
			opts.CurrentTime = certs[0].NotAfter
		}

		if len(c.config.InsecureServerNameToVerify) == 0 {
			opts.DNSName = c.effectiveServerName()
		} else if c.config.InsecureServerNameToVerify != "*" {
			opts.DNSName = c.config.InsecureServerNameToVerify
		}
		// [UTLS SECTION END]

		if len(certs) > 1 {
			opts.Intermediates = x509.NewCertPool()
			for _, cert := range certs[1:] {
				opts.Intermediates.AddCert(cert)
			}
		}
		chains, err := certs[0].Verify(opts)
		if err != nil {
			c.sendAlert(alertBadCertificate)
			return &CertificateVerificationError{UnverifiedCertificates: certs, Err: err}
		}

		c.verifiedChains, err = fipsAllowedChains(chains)
		if err != nil {
			c.sendAlert(alertBadCertificate)
			return &CertificateVerificationError{UnverifiedCertificates: certs, Err: err}
		}
	}

	switch certs[0].PublicKey.(type) {
	case *rsa.PublicKey, *ecdsa.PublicKey, ed25519.PublicKey:
		break
	default:
		c.sendAlert(alertUnsupportedCertificate)
		return fmt.Errorf("tls: server's certificate contains an unsupported type of public key: %T", certs[0].PublicKey)
	}

	if !skipCertCache {
		c.activeCertHandles = handles
		committed = true
	}

	if c.config.VerifyPeerCertificate != nil && !echRejected {
		if err := c.config.VerifyPeerCertificate(certificates, c.verifiedChains); err != nil {
			c.sendAlert(alertBadCertificate)
			return err
		}
	}

	if c.config.VerifyConnection != nil && !echRejected {
		if err := c.config.VerifyConnection(c.connectionStateLocked()); err != nil {
			c.sendAlert(alertBadCertificate)
			return err
		}
	}

	return nil
}

// certificateRequestInfoFromMsg generates a CertificateRequestInfo from a TLS
// <= 1.2 CertificateRequest, making an effort to fill in missing information.
func certificateRequestInfoFromMsg(ctx context.Context, vers uint16, certReq *certificateRequestMsg) *CertificateRequestInfo {
	cri := &CertificateRequestInfo{
		AcceptableCAs: certReq.certificateAuthorities,
		Version:       vers,
		ctx:           ctx,
	}

	var rsaAvail, ecAvail bool
	for _, certType := range certReq.certificateTypes {
		switch certType {
		case certTypeRSASign:
			rsaAvail = true
		case certTypeECDSASign:
			ecAvail = true
		}
	}

	if !certReq.hasSignatureAlgorithm {
		// Prior to TLS 1.2, signature schemes did not exist. In this case we
		// make up a list based on the acceptable certificate types, to help
		// GetClientCertificate and SupportsCertificate select the right certificate.
		// The hash part of the SignatureScheme is a lie here, because
		// TLS 1.0 and 1.1 always use MD5+SHA1 for RSA and SHA1 for ECDSA.
		switch {
		case rsaAvail && ecAvail:
			cri.SignatureSchemes = []SignatureScheme{
				ECDSAWithP256AndSHA256, ECDSAWithP384AndSHA384, ECDSAWithP521AndSHA512,
				PKCS1WithSHA256, PKCS1WithSHA384, PKCS1WithSHA512, PKCS1WithSHA1,
			}
		case rsaAvail:
			cri.SignatureSchemes = []SignatureScheme{
				PKCS1WithSHA256, PKCS1WithSHA384, PKCS1WithSHA512, PKCS1WithSHA1,
			}
		case ecAvail:
			cri.SignatureSchemes = []SignatureScheme{
				ECDSAWithP256AndSHA256, ECDSAWithP384AndSHA384, ECDSAWithP521AndSHA512,
			}
		}
		return cri
	}

	// Filter the signature schemes based on the certificate types.
	// See RFC 5246, Section 7.4.4 (where it calls this "somewhat complicated").
	cri.SignatureSchemes = make([]SignatureScheme, 0, len(certReq.supportedSignatureAlgorithms))
	for _, sigScheme := range certReq.supportedSignatureAlgorithms {
		sigType, _, err := typeAndHashFromSignatureScheme(sigScheme)
		if err != nil {
			continue
		}
		switch sigType {
		case signatureECDSA, signatureEd25519:
			if ecAvail {
				cri.SignatureSchemes = append(cri.SignatureSchemes, sigScheme)
			}
		case signatureRSAPSS, signaturePKCS1v15:
			if rsaAvail {
				cri.SignatureSchemes = append(cri.SignatureSchemes, sigScheme)
			}
		}
	}

	return cri
}

func (c *Conn) getClientCertificate(cri *CertificateRequestInfo) (*Certificate, error) {
	if c.config.GetClientCertificate != nil {
		return c.config.GetClientCertificate(cri)
	}

	for _, chain := range c.config.Certificates {
		if err := cri.SupportsCertificate(&chain); err != nil {
			continue
		}
		return &chain, nil
	}

	// No acceptable certificate found. Don't send a certificate.
	return new(Certificate), nil
}

// clientSessionCacheKey returns a key used to cache sessionTickets that could
// be used to resume previously negotiated TLS sessions with a server.
func (c *Conn) clientSessionCacheKey() string {
	if sn := c.effectiveServerName(); len(sn) > 0 {
		return sn
	}
	if c.conn != nil {
		return c.conn.RemoteAddr().String()
	}
	return ""
}

// maybeIPAddr quickly rejects strings that cannot possibly be IPv4/IPv6
// literals before calling netip.ParseAddr, avoiding ParseAddr overhead for
// ordinary DNS hostnames on every handshake.
func maybeIPAddr(s string) bool {
	if len(s) == 0 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= '0' && c <= '9') || c == '.' || c == ':' || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F') {
			continue
		}
		return false
	}
	return true
}

// hostnameInSNI converts name into an appropriate hostname for SNI.
// Literal IP addresses and absolute FQDNs are not permitted as SNI values.
// See RFC 6066, Section 3.
func hostnameInSNI(name string) string {
	host := name
	if len(host) > 0 && host[0] == '[' && host[len(host)-1] == ']' {
		host = host[1 : len(host)-1]
	}
	if i := strings.LastIndex(host, "%"); i > 0 {
		host = host[:i]
	}
	if maybeIPAddr(host) {
		if _, err := netip.ParseAddr(host); err == nil {
			return ""
		}
	}
	for len(name) > 0 && name[len(name)-1] == '.' {
		name = name[:len(name)-1]
	}
	return name
}

func computeAndUpdatePSK(m *clientHelloMsg, binderKey []byte, transcript hash.Hash, h crypto.Hash) error {
	bindersLen := 2 // uint16 length prefix
	for _, binder := range m.pskBinders {
		bindersLen += 1 + len(binder)
	}
	var fullMessage []byte
	if m.original != nil {
		fullMessage = m.original
	} else {
		buf := getBuf(max(m.marshaledSize(), 256))
		defer putBuf(buf)
		b := cryptobyte.GetBuilder(buf[:0])
		defer cryptobyte.PutBuilder(b)
		if err := m.marshalTo(b); err != nil {
			return err
		}
		var err error
		fullMessage, err = b.Bytes()
		if err != nil {
			return err
		}
	}
	if len(fullMessage) < bindersLen {
		return errors.New("tls: internal error: ClientHello shorter than PSK binders")
	}
	transcript.Write(fullMessage[:len(fullMessage)-bindersLen])
	if len(m.pskBinders) == 1 && len(m.pskBinders[0]) == h.Size() {
		hkdf.TLS13FinishedHashInto(h, m.pskBinders[0][:0], binderKey, transcript)
		return nil
	}
	pskBinders := [][]byte{hkdf.TLS13FinishedHash(h, binderKey, transcript)}
	return m.updateBinders(pskBinders)
}
