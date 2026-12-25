// Copyright 2017 Google Inc. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package tls

import (
	"context"
	"crypto/cipher"
	"crypto/mlkem"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
	"io"
	"net"
	"slices"
	"strconv"
	"sync"

	"github.com/refraction-networking/utls/internal/fips140tls"
	"github.com/refraction-networking/utls/internal/hkdf"
)

type ClientHelloBuildStatus int

const NotBuilt ClientHelloBuildStatus = 0
const BuildByUtls ClientHelloBuildStatus = 1
const BuildByGoTLS ClientHelloBuildStatus = 2

type UConn struct {
	*Conn

	Extensions        []TLSExtension
	ClientHelloID     ClientHelloID
	sessionController *sessionController

	clientHelloBuildStatus ClientHelloBuildStatus
	presetApplied          bool
	clientHelloSpec        *ClientHelloSpec

	HandshakeState PubClientHandshakeState

	greaseSeed [ssl_grease_last_index]uint16

	omitSNIExtension bool

	// skipResumptionOnNilExtension is copied from `Config.PreferSkipResumptionOnNilExtension`.
	//
	// By default, if ClientHelloSpec is predefined or utls-generated (as opposed to HelloCustom), this flag will be updated to true.
	skipResumptionOnNilExtension bool

	// certCompressionAlgs represents the set of advertised certificate compression
	// algorithms, as specified in the ClientHello. This is only relevant client-side, for the
	// server certificate. All other forms of certificate compression are unsupported.
	certCompressionAlgs []CertCompressionAlgo

	// ech extension is a shortcut to the ECH extension in the Extensions slice if there is one.
	ech ECHExtension

	// echCtx is the echContex returned by makeClientHello()
	echCtx *echClientContext

	// rawHelloMu guards rawHelloBuf, inHandshake, and helloClosed so
	// MarshalClientHelloNoECH's pooled ClientHello buffer is never double-put,
	// freed while clientHandshake is reading hello.original, or confused with a
	// non-pooled Hello.Raw (such as HelloGolang's).
	rawHelloMu  sync.Mutex
	rawHelloBuf []byte
	inHandshake bool
	helloClosed bool

	// Embedded backing storage for 1:1 per-UConn structs to avoid separate heap allocations.
	connVal             Conn
	helloVal            PubClientHelloMsg
	privateHelloVal     clientHelloMsg
	privateKeySharesVal [4]keyShare
	serverHelloVal      PubServerHelloMsg
	suite13Val          PubCipherSuiteTLS13
	sessionCtrlVal      sessionController
	keyShareKeysVal     KeySharePrivateKeys
	randBuf             [64 + 2*ssl_grease_last_index]byte
	mlkemKeyShareBuf    [mlkem.EncapsulationKeySize768 + x25519PublicKeySize]byte
}

// UClient returns a new uTLS client, with behavior depending on clientHelloID.
// Config CAN be nil, but make sure to eventually specify ServerName.
func UClient(conn net.Conn, config *Config, clientHelloID ClientHelloID) *UConn {
	return newUClient(conn, config, clientHelloID, true)
}

func newUClient(conn net.Conn, config *Config, clientHelloID ClientHelloID, withRawInput bool) *UConn {
	if config == nil {
		config = &Config{}
	}
	uconn := &UConn{
		ClientHelloID: clientHelloID,
	}
	initTLSConn(&uconn.connVal, conn, config, true, withRawInput)
	tlsConn := &uconn.connVal
	uconn.Conn = tlsConn
	uconn.HandshakeState = PubClientHandshakeState{
		C:     tlsConn,
		Hello: &uconn.helloVal,
		uconn: uconn,
	}
	uconn.handshakeFn = uconn.clientHandshake
	uconn.sessionCtrlVal.uconnRef = uconn
	uconn.sessionController = &uconn.sessionCtrlVal
	uconn.utls.sessionController = uconn.sessionController
	uconn.skipResumptionOnNilExtension = config.PreferSkipResumptionOnNilExtension || clientHelloID.Client != helloCustom
	return uconn
}

// BuildHandshakeState behavior varies based on ClientHelloID and
// whether it was already called before.
// If HelloGolang:
//
//	[only once] make default ClientHello and overwrite existing state
//
// If any other mimicking ClientHelloID is used:
//
//	[only once] make ClientHello based on ID and overwrite existing state
//	[each call] apply uconn.Extensions config to internal crypto/tls structures
//	[each call] marshal ClientHello.
//
// BuildHandshakeState is automatically called before uTLS performs handshake,
// and should only be called explicitly to inspect/change fields of
// default/mimicked ClientHello.
// With the excpetion of session ticket and psk extensions, which cannot be changed
// after calling BuildHandshakeState, all other fields can be modified.
func (uconn *UConn) BuildHandshakeState() error {
	return uconn.buildHandshakeState(true)
}

// BuildHandshakeStateWithoutSession is the same as BuildHandshakeState, but does not
// set the session. This is only useful when you want to inspect the ClientHello before
// setting the session manually through SetSessionTicketExtension or SetPSKExtension.
// BuildHandshakeState is automatically called before uTLS performs handshake.
func (uconn *UConn) BuildHandshakeStateWithoutSession() error {
	return uconn.buildHandshakeState(false)
}

func (uconn *UConn) buildHandshakeState(loadSession bool) error {
	if uconn.ClientHelloID == HelloGolang {
		if uconn.clientHelloBuildStatus == BuildByGoTLS {
			return nil
		}
		uAssert(uconn.clientHelloBuildStatus == NotBuilt, "BuildHandshakeState failed: invalid call, client hello has already been built by utls")

		// use default Golang ClientHello.
		hello, keySharePrivate, ech, err := uconn.makeClientHello()
		if err != nil {
			return err
		}

		uconn.HandshakeState.Hello = hello.getPublicPtr()
		uconn.HandshakeState.State13.KeyShareKeys = keySharePrivate.ToPublic()
		uconn.HandshakeState.C = uconn.Conn
		uconn.setECHCtx(ech)
		uconn.clientHelloBuildStatus = BuildByGoTLS
	} else {
		uAssert(uconn.clientHelloBuildStatus == BuildByUtls || uconn.clientHelloBuildStatus == NotBuilt, "BuildHandshakeState failed: invalid call, client hello has already been built by go-tls")
		if !uconn.presetApplied {
			err := uconn.applyPresetByID(uconn.ClientHelloID)
			if err != nil {
				return err
			}
			if uconn.omitSNIExtension {
				uconn.removeSNIExtension()
			}
			uconn.presetApplied = true
		}

		err := uconn.ApplyConfig()
		if err != nil {
			return err
		}

		if loadSession {
			err = uconn.uLoadSession()
			if err != nil {
				return err
			}
		}

		err = uconn.MarshalClientHello()
		if err != nil {
			return err
		}

		if loadSession {
			if err := uconn.uApplyPatch(); err != nil {
				return err
			}
			uconn.sessionController.finalCheck()
			uconn.clientHelloBuildStatus = BuildByUtls
		}

	}
	return nil
}

func (uconn *UConn) uLoadSession() error {
	if len(uconn.config.EncryptedClientHelloConfigList) > 0 {
		if hasManualSessionTicket(uconn.sessionController.sessionTicketExt) {
			return errors.New("utls: ECH does not support manual session ticket override")
		}
		if psk := uconn.sessionController.pskExtension; psk != nil && psk.IsInitialized() {
			return errors.New("utls: ECH does not support manual PSK override")
		}
	}
	switch uconn.sessionController.shouldLoadSession() {
	case shouldReturn:
	case shouldSetTicket:
		if len(uconn.config.EncryptedClientHelloConfigList) > 0 {
			return errors.New("utls: ECH does not support manual session ticket override")
		}
		uconn.sessionController.setSessionTicketToUConn()
	case shouldSetPsk:
		if len(uconn.config.EncryptedClientHelloConfigList) > 0 {
			return errors.New("utls: ECH does not support manual PSK override")
		}
		uconn.sessionController.setPskToUConn()
	case shouldLoad:
		if cfg := uconn.config; cfg.SessionTicketsDisabled || uconn.effectiveClientSessionCache() == nil || len(cfg.EncryptedClientHelloConfigList) > 0 {
			return nil
		}
		if uconn.quic != nil {
			// QUIC is TLS 1.3-only; skip loading (and avoid spurious QUICResumeSession
			// events) when the uTLS preset has no real PSK extension.
			if uconn.sessionController.pskExtension == nil {
				return nil
			}
			if _, isFake := uconn.sessionController.pskExtension.(*FakePreSharedKeyExtension); isFake {
				return nil
			}
		}
		if psk, isFake := uconn.sessionController.pskExtension.(*FakePreSharedKeyExtension); isFake && psk.IsInitialized() {
			return nil
		}
		hello := uconn.HandshakeState.Hello.copyToPrivate(&uconn.privateHelloVal, uconn.privateKeySharesVal[:])
		uconn.sessionController.utlsAboutToLoadSession()
		session, earlySecret, binderKey, err := uconn.loadSession(hello)
		if session == nil || err != nil {
			return err
		}
		if session.version != VersionTLS13 {
			// We use the session ticket extension for pre-TLS 1.3 session resumption
			uconn.sessionController.initSessionTicketExt(session, hello.sessionTicket)
			uconn.sessionController.setSessionTicketToUConn()
		} else if _, isFake := uconn.sessionController.pskExtension.(*FakePreSharedKeyExtension); !isFake {
			uconn.sessionController.initPskExt(session, earlySecret, binderKey, hello.pskIdentities)
		}
	}

	return nil
}

func (uconn *UConn) uApplyPatch() error {
	helloLen := len(uconn.HandshakeState.Hello.Raw)
	if uconn.sessionController.shouldUpdateBinders() {
		if err := uconn.sessionController.updateBinders(); err != nil {
			return err
		}
		uconn.sessionController.setPskToUConn()
	}
	uAssert(helloLen == len(uconn.HandshakeState.Hello.Raw), "tls: uApplyPatch Failed: the patch should never change the length of the marshaled clientHello")
	return nil
}

func (uconn *UConn) DidTls12Resume() bool {
	return uconn.didResume
}

// SetSessionState sets the session ticket, which may be preshared or fake.
// If session is nil, the body of session ticket extension will be unset,
// but the extension itself still MAY be present for mimicking purposes.
// Session tickets to be reused - use same cache on following connections.
//
// Deprecated: This method is deprecated in favor of SetSessionTicketExtension,
// as it only handles session override of TLS 1.2
func (uconn *UConn) SetSessionState(session *ClientSessionState) error {
	sessionTicketExt := &SessionTicketExtension{Initialized: true}
	if session != nil && session.session != nil {
		sessionTicketExt.Ticket = session.session.ticket
		sessionTicketExt.Session = session.session
	}
	return uconn.SetSessionTicketExtension(sessionTicketExt)
}

// SetSessionTicket sets the session ticket extension.
// If extension is nil, this will be a no-op.
func (uconn *UConn) SetSessionTicketExtension(sessionTicketExt ISessionTicketExtension) error {
	if uconn.config.SessionTicketsDisabled || uconn.effectiveClientSessionCache() == nil {
		return fmt.Errorf("tls: SetSessionTicketExtension failed: session is disabled")
	}
	if sessionTicketExt == nil {
		return nil
	}
	return uconn.sessionController.overrideSessionTicketExt(sessionTicketExt)
}

// SetPskExtension sets the psk extension for tls 1.3 resumption. This is a no-op if the psk is nil.
func (uconn *UConn) SetPskExtension(pskExt PreSharedKeyExtension) error {
	if uconn.config.SessionTicketsDisabled || uconn.effectiveClientSessionCache() == nil {
		return fmt.Errorf("tls: SetPskExtension failed: session is disabled")
	}
	if pskExt == nil {
		return nil
	}

	uconn.HandshakeState.Hello.TicketSupported = true
	return uconn.sessionController.overridePskExt(pskExt)
}

// If you want session tickets to be reused - use same cache on following connections
func (uconn *UConn) SetSessionCache(cache ClientSessionCache) {
	uconn.utls.clientSessionCache = cache
	uconn.utls.clientSessionCacheSet = true
	uconn.HandshakeState.Hello.TicketSupported = true
}

// SetClientRandom sets client random explicitly.
// BuildHandshakeFirst() must be called before SetClientRandom.
// r must to be 32 bytes long.
func (uconn *UConn) SetClientRandom(r []byte) error {
	if len(r) != 32 {
		return errors.New("Incorrect client random length! Expected: 32, got: " + strconv.Itoa(len(r)))
	} else {
		uconn.HandshakeState.Hello.Random = make([]byte, 32)
		copy(uconn.HandshakeState.Hello.Random, r)
		return nil
	}
}

func (uconn *UConn) SetSNI(sni string) {
	// Store raw sni (including IP literals) so effectiveServerName() retains it
	// for certificate IP SAN verification and session cache keys; SNIExtension
	// omits wire SNI for IP literals via hostnameInSNI.
	uconn.utls.serverName = sni
	uconn.utls.serverNameSet = true
	if len(uconn.config.EncryptedClientHelloConfigList) > 0 {
		return
	}
	for _, ext := range uconn.Extensions {
		sniExt, ok := ext.(*SNIExtension)
		if ok {
			sniExt.ServerName = sni
		}
	}
}

// RemoveSNIExtension removes SNI from the list of extensions sent in ClientHello
// It returns an error when used with HelloGolang ClientHelloID
func (uconn *UConn) RemoveSNIExtension() error {
	if uconn.ClientHelloID == HelloGolang {
		return fmt.Errorf("cannot call RemoveSNIExtension on a UConn with a HelloGolang ClientHelloID")
	}
	uconn.omitSNIExtension = true
	if uconn.presetApplied {
		uconn.removeSNIExtension()
	}
	return nil
}

func (uconn *UConn) removeSNIExtension() {
	filteredExts := make([]TLSExtension, 0, len(uconn.Extensions))
	for _, e := range uconn.Extensions {
		if _, ok := e.(*SNIExtension); !ok {
			filteredExts = append(filteredExts, e)
		}
	}
	uconn.Extensions = filteredExts
	if uconn.HandshakeState.Hello != nil {
		uconn.HandshakeState.Hello.ServerName = ""
	}
}

// Handshake runs the client handshake using given clientHandshakeState
// Requires hs.hello, and, optionally, hs.session to be set.
func (c *UConn) Handshake() error {
	return c.HandshakeContext(context.Background())
}

// HandshakeContext runs the client or server handshake
// protocol if it has not yet been run.
//
// The provided Context must be non-nil. If the context is canceled before
// the handshake is complete, the handshake is interrupted and an error is returned.
// Once the handshake has completed, cancellation of the context will not affect the
// connection.
func (c *UConn) HandshakeContext(ctx context.Context) error {
	// Delegate to unexported method for named return
	// without confusing documented signature.
	return c.handshakeContext(ctx)
}

func (c *UConn) handshakeContext(ctx context.Context) (ret error) {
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

	// Register a cancellation callback if this context might be canceled.
	// (The background context cannot).
	//
	// If ctx is canceled before the handshake returns, close the connection
	// to unblock any pending I/O and return the context error.
	if c.quic != nil {
		c.quic.cancelc = handshakeCtx.Done()
		c.quic.cancel = cancel
	} else if ctx.Done() != nil {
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

	defer c.enterHandshake()()

	// [uTLS section begins]
	if c.isClient {
		c.handshakeErr = c.BuildHandshakeState()
	}
	// [uTLS section ends]
	if c.handshakeErr == nil {
		c.handshakeErr = c.handshakeFn(handshakeCtx)
	}

	// Release key share keys and ECH context after handshake — they are only
	// needed during the TLS handshake (for ECDHE, ML-KEM decapsulation, and
	// ECH encryption/confirmation). Nil'ing both the State13 pointer target and
	// the embedded keyShareKeysVal ensures TLS 1.2 connections (which zero
	// State13 before returning here) never retain ML-KEM/ECDHE private keys.
	if c.HandshakeState.State13.KeyShareKeys != nil {
		c.HandshakeState.State13.KeyShareKeys.Mlkem = nil
		c.HandshakeState.State13.KeyShareKeys.MlkemEcdhe = nil
		c.HandshakeState.State13.KeyShareKeys.extraMlkem = nil
		c.HandshakeState.State13.KeyShareKeys.Ecdhe = nil
		c.HandshakeState.State13.KeyShareKeys.extraEcdhe = nil
	}
	c.HandshakeState.State13.EcdheKey = nil
	c.keyShareKeysVal = KeySharePrivateKeys{}
	c.releaseECHCtx()

	if c.handshakeErr == nil {
		c.handshakes++
		if c.hand != nil && c.hand.Len() == 0 {
			c.hand.Reset()
		}
		if c.input.Len() == 0 && c.rawInput != nil && c.rawInput.Len() == 0 {
			c.rawInput.Reset()
		}
	} else {
		// If an error occurred during the hadshake try to flush the
		// alert that might be left in the buffer.
		c.flush()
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

// Copy-pasted from tls.Conn in its entirety. But c.Handshake() is now utls' one, not tls.
// Write writes data to the connection.
func (c *UConn) Write(b []byte) (int, error) {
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
	defer c.out.Unlock()

	if err := c.out.err; err != nil {
		return 0, err
	}

	if !c.isHandshakeComplete.Load() {
		return 0, alertInternalError
	}

	if c.closeNotifySent {
		return 0, errShutdown
	}

	// SSL 3.0 and TLS 1.0 are susceptible to a chosen-plaintext
	// attack when using block mode ciphers due to predictable IVs.
	// This can be prevented by splitting each Application Data
	// record into two records, effectively randomizing the IV.
	//
	// https://www.openssl.org/~bodo/tls-cbc.txt
	// https://bugzilla.mozilla.org/show_bug.cgi?id=665814
	// https://www.imperialviolet.org/2012/01/15/beastfollowup.html

	var m int
	if len(b) > 1 && c.vers <= VersionTLS10 {
		if _, ok := c.out.cipher.(cipher.BlockMode); ok {
			n, err := c.writeRecordLocked(recordTypeApplicationData, b[:1])
			if err != nil {
				return n, c.out.setErrorLocked(err)
			}
			m, b = 1, b[1:]
		}
	}

	n, err := c.writeRecordLocked(recordTypeApplicationData, b)
	return n + m, c.out.setErrorLocked(err)
}

func (uconn *UConn) ApplyConfig() error {
	uconn.utls.offeredALPSMask = 0
	uconn.utls.offeredALPSOld = nil
	uconn.utls.offeredALPSNew = nil
	for _, ext := range uconn.Extensions {
		err := ext.writeToUConn(uconn)
		if err != nil {
			return err
		}
	}
	return nil
}

// extensionWireID returns the TLS extension ID for built-in TLSExtension
// implementations without serializing the full extension payload. It returns
// ok=false for unknown/external TLSExtension types so the caller can fall back
// to ext.Read.
func extensionWireID(ext TLSExtension) (uint16, bool) {
	switch e := ext.(type) {
	case *SNIExtension:
		return extensionServerName, true
	case *StatusRequestExtension:
		return extensionStatusRequest, true
	case *SupportedCurvesExtension:
		return extensionSupportedCurves, true
	case *SupportedPointsExtension:
		return extensionSupportedPoints, true
	case *SignatureAlgorithmsExtension:
		return extensionSignatureAlgorithms, true
	case *StatusRequestV2Extension:
		return extensionStatusRequestV2, true
	case *SignatureAlgorithmsCertExtension:
		return extensionSignatureAlgorithmsCert, true
	case *ALPNExtension:
		return extensionALPN, true
	case *ApplicationSettingsExtension:
		return utlsExtensionApplicationSettings, true
	case *ApplicationSettingsExtensionNew:
		return utlsExtensionApplicationSettingsNew, true
	case *SCTExtension:
		return extensionSCT, true
	case *GenericExtension:
		return e.Id, true
	case *ExtendedMasterSecretExtension:
		return extensionExtendedMasterSecret, true
	case *UtlsGREASEExtension:
		return e.Value, true
	case *UtlsPaddingExtension:
		return utlsExtensionPadding, true
	case *UtlsCompressCertExtension:
		return utlsExtensionCompressCertificate, true
	case *KeyShareExtension:
		return extensionKeyShare, true
	case *QUICTransportParametersExtension:
		return extensionQUICTransportParameters, true
	case *PSKKeyExchangeModesExtension:
		return extensionPSKModes, true
	case *SupportedVersionsExtension:
		return extensionSupportedVersions, true
	case *CookieExtension:
		return extensionCookie, true
	case *NPNExtension:
		return extensionNextProtoNeg, true
	case *RenegotiationInfoExtension:
		return extensionRenegotiationInfo, true
	case *FakeChannelIDExtension:
		if e.OldExtensionID {
			return fakeOldExtensionChannelID, true
		}
		return fakeExtensionChannelID, true
	case *FakeRecordSizeLimitExtension:
		return fakeRecordSizeLimit, true
	case *FakeTokenBindingExtension:
		return fakeExtensionTokenBinding, true
	case *FakeDelegatedCredentialsExtension:
		return fakeExtensionDelegatedCredentials, true
	case *SessionTicketExtension:
		return extensionSessionTicket, true
	case *UtlsPreSharedKeyExtension, *FakePreSharedKeyExtension:
		return extensionPreSharedKey, true
	case *GREASEEncryptedClientHelloExtension:
		return utlsExtensionECH, true
	default:
		return 0, false
	}
}

func (uconn *UConn) extensionsList() []uint16 {
	return uconn.extensionsListAppend(make([]uint16, 0, len(uconn.Extensions)))
}

func (uconn *UConn) extensionsListAppend(outerExts []uint16) []uint16 {
	if len(uconn.Extensions) == 0 {
		return outerExts
	}
	var buf []byte
	defer func() {
		if buf != nil {
			putBuf(buf)
		}
	}()
	for _, ext := range uconn.Extensions {
		if _, ok := ext.(EncryptedClientHelloExtension); ok {
			// Avoid triggering GREASEEncryptedClientHelloExtension.init()
			// (crypto/rand + heap alloc) when only its wire ID is needed.
			outerExts = append(outerExts, extensionEncryptedClientHello)
			continue
		}
		extLen := ext.Len()
		if extLen < 2 {
			outerExts = append(outerExts, 0)
			continue
		}
		if id, ok := extensionWireID(ext); ok {
			outerExts = append(outerExts, id)
			continue
		}
		if len(buf) < extLen {
			if buf != nil {
				putBuf(buf)
			}
			buf = getBuf(max(extLen, 2000))
		}
		clear(buf[:extLen])
		ext.Read(buf[:extLen])
		outerExts = append(outerExts, binary.BigEndian.Uint16(buf[:2]))
	}
	return outerExts
}

func (uconn *UConn) computeAndUpdateOuterECHExtension(inner *clientHelloMsg, ech *echClientContext, useKey bool) error {
	// This function is mostly copied from
	// https://github.com/refraction-networking/utls/blob/e430876b1d82fdf582efc57f3992d448e7ab3d8a/ech.go#L408
	var encapKey []byte
	if useKey {
		encapKey = ech.encapsulatedKey
	}

	var outerExtsBuf [32]uint16
	innerPool := getBuf(512)
	encodedInner, err := encodeInnerClientHelloReorderOuterExtsInto(innerPool[:0], inner, int(ech.config.MaxNameLength), uconn.extensionsListAppend(outerExtsBuf[:0]))
	if err != nil {
		clear(innerPool[:cap(innerPool)])
		putBuf(innerPool)
		return err
	}
	ech.releaseEncodedInner()
	ech.encodedInner = encodedInner
	ech.encodedInnerPool = innerPool
	success := false
	defer func() {
		if !success {
			ech.releaseEncodedInner()
		}
	}()

	encryptedLen := len(encodedInner) + 16
	payloadPlaceholder := hkdf.GetBufOrMake(encryptedLen)
	defer hkdf.PutBufIfSet(payloadPlaceholder)
	clear(payloadPlaceholder)
	outerECHExt, err := generateOuterECHExt(ech.config.ConfigID, ech.kdfID, ech.aeadID, encapKey, payloadPlaceholder)
	if err != nil {
		return err
	}

	echExtIdx := slices.IndexFunc(uconn.Extensions, func(ext TLSExtension) bool {
		_, ok := ext.(EncryptedClientHelloExtension)
		return ok
	})
	if echExtIdx < 0 {
		return fmt.Errorf("extension satisfying EncryptedClientHelloExtension not present")
	}
	oldExt := uconn.Extensions[echExtIdx]
	defer func() {
		uconn.Extensions[echExtIdx] = oldExt
	}()

	uconn.Extensions[echExtIdx] = &GenericExtension{
		Id:   extensionEncryptedClientHello,
		Data: outerECHExt,
	}

	extDataOff, err := uconn.marshalClientHelloNoECH(echExtIdx)
	if err != nil {
		return err
	}

	serializedOuter := uconn.HandshakeState.Hello.Raw[4:]
	if extDataOff >= 0 && len(outerECHExt) >= len(payloadPlaceholder) {
		// Seal directly into outerECHExt[payloadOff:payloadOff] (avoiding a heap
		// ciphertext allocation) and mirror the sealed bytes into Hello.Raw.
		payloadOff := len(outerECHExt) - len(payloadPlaceholder)
		encryptedInner, err := ech.hpkeContext.SealInto(outerECHExt[payloadOff:payloadOff], serializedOuter, encodedInner)
		if err != nil {
			return err
		}
		if len(encryptedInner) == len(payloadPlaceholder) {
			copy(uconn.HandshakeState.Hello.Raw[extDataOff+payloadOff:extDataOff+len(outerECHExt)], encryptedInner)
			ech.outerECHPayload = outerECHExt
			success = true
			return nil
		}
		outerECHExt, err = generateOuterECHExt(ech.config.ConfigID, ech.kdfID, ech.aeadID, encapKey, encryptedInner)
		if err != nil {
			return err
		}
	} else {
		encryptedInner, err := ech.hpkeContext.Seal(serializedOuter, encodedInner)
		if err != nil {
			return err
		}
		outerECHExt, err = generateOuterECHExt(ech.config.ConfigID, ech.kdfID, ech.aeadID, encapKey, encryptedInner)
		if err != nil {
			return err
		}
	}
	ech.outerECHPayload = outerECHExt
	uconn.Extensions[echExtIdx] = &GenericExtension{
		Id:   extensionEncryptedClientHello,
		Data: outerECHExt,
	}

	if err := uconn.MarshalClientHelloNoECH(); err != nil {
		return err
	}

	success = true
	return nil

}

func (uconn *UConn) MarshalClientHello() error {
	if len(uconn.config.EncryptedClientHelloConfigList) > 0 {
		// Reuse uconn.echCtx initialized by ApplyPreset when it has not yet
		// sealed a ClientHello (HPKE Sender seqNum is stateful). Otherwise
		// build a fresh ECH context without invoking makeClientHello's wasted
		// ML-KEM-768/ECDHE key generation.
		ech := uconn.currentECHCtx()
		if ech == nil || ech.innerHello != nil {
			var err error
			ech, err = uconn.makeECHClientContext()
			if err != nil {
				return err
			}
		}

		// Always enforce the ECH outer PublicName on the outer ClientHello's
		// SNI extension so SetSNI() or post-ApplyPreset ECH configuration can
		// never leak the private inner ServerName in plaintext.
		publicName := hostnameInSNI(string(ech.config.PublicName))
		for _, ext := range uconn.Extensions {
			if sniExt, ok := ext.(*SNIExtension); ok {
				sniExt.ServerName = publicName
			}
		}
		uconn.HandshakeState.Hello.ServerName = publicName

		inner, err := uconn.makeECHInnerClientHello()
		if err != nil {
			return err
		}

		// copy compressed extensions to the ClientHelloInner
		inner.keyShares = KeyShares(uconn.HandshakeState.Hello.KeyShares).ToPrivate()
		inner.supportedSignatureAlgorithms = uconn.HandshakeState.Hello.SupportedSignatureAlgorithms
		inner.supportedSignatureAlgorithmsCert = uconn.HandshakeState.Hello.SupportedSignatureAlgorithmsCert
		inner.sessionId = uconn.HandshakeState.Hello.SessionId
		inner.supportedCurves = uconn.HandshakeState.Hello.SupportedCurves
		inner.alpnProtocols = uconn.HandshakeState.Hello.AlpnProtocols
		inner.pskModes = uconn.HandshakeState.Hello.PskModes
		if len(uconn.HandshakeState.Hello.CipherSuites) > 0 {
			var innerSuites []uint16
			fips := fips140tls.Required()
			for _, id := range uconn.HandshakeState.Hello.CipherSuites {
				if cipherSuiteTLS13ByID(id) == nil {
					continue
				}
				if fips && !slices.Contains(defaultCipherSuitesTLS13FIPS, id) {
					continue
				}
				innerSuites = append(innerSuites, id)
			}
			if len(innerSuites) > 0 {
				inner.cipherSuites = innerSuites
			}
		}

		ech.innerHello = inner

		if err := uconn.computeAndUpdateOuterECHExtension(inner, ech, true); err != nil {
			return err
		}

		uconn.setECHCtx(ech)
		return nil
	}

	if err := uconn.MarshalClientHelloNoECH(); err != nil {
		return err
	}

	return nil

}

// MarshalClientHelloNoECH marshals ClientHello as if there was no
// ECH extension present.
func (uconn *UConn) MarshalClientHelloNoECH() error {
	_, err := uconn.marshalClientHelloNoECH(-1)
	return err
}

func (uconn *UConn) marshalClientHelloNoECH(trackExtIdx int) (int, error) {
	hello := uconn.HandshakeState.Hello
	if hello == nil {
		return -1, errors.New("utls: nil HandshakeState.Hello")
	}
	if len(hello.SessionId) > 255 {
		return -1, errors.New("utls: SessionId length exceeds 255 bytes")
	}
	if len(hello.CipherSuites) > 0x7fff {
		return -1, errors.New("utls: CipherSuites length exceeds 65535 bytes")
	}
	if len(hello.CompressionMethods) > 255 {
		return -1, errors.New("utls: CompressionMethods length exceeds 255 bytes")
	}
	headerLength := 2 + 32 + 1 + len(hello.SessionId) +
		2 + len(hello.CipherSuites)*2 +
		1 + len(hello.CompressionMethods)

	extensionsLen := 0
	var paddingExt *UtlsPaddingExtension // reference to padding extension, if present
	paddingIdx := -1
	var extLensStack [32]int
	var extLens []int
	if len(uconn.Extensions) <= len(extLensStack) {
		extLens = extLensStack[:len(uconn.Extensions)]
	} else {
		extLens = make([]int, len(uconn.Extensions))
	}
	for i, ext := range uconn.Extensions {
		if pe, ok := ext.(*UtlsPaddingExtension); !ok {
			// If not padding - just add length of extension to total length
			l := ext.Len()
			if l < 0 {
				return -1, errors.New("utls: extension returned negative length")
			}
			extLens[i] = l
			extensionsLen += l
		} else {
			// If padding - process it later
			if paddingExt == nil {
				paddingExt = pe
				paddingIdx = i
			} else {
				return -1, errors.New("multiple padding extensions")
			}
		}
	}

	if paddingExt != nil {
		// determine padding extension presence and length
		paddingExt.Update(headerLength + 4 + extensionsLen + 2)
		l := paddingExt.Len()
		if l < 0 {
			return -1, errors.New("utls: padding extension returned negative length")
		}
		extLens[paddingIdx] = l
		extensionsLen += l
	}

	if extensionsLen > 0xffff {
		return -1, errors.New("utls: extensions length exceeds 65535 bytes")
	}

	helloLen := headerLength
	if len(uconn.Extensions) > 0 {
		helloLen += 2 + extensionsLen // 2 bytes for extensions' length
	}
	if helloLen > 0xffffff {
		return -1, errors.New("utls: ClientHello length exceeds maximum handshake message size")
	}

	uconn.releaseRawHelloBuf()

	//raw := make([]byte, 0, helloLen+4)
	rawBuf := getBuf(helloLen + 4)
	raw := rawBuf[:0]
	raw = append(raw, byte(typeClientHello))
	raw = append(raw, byte(helloLen>>16), byte(helloLen>>8), byte(helloLen))
	raw = binary.BigEndian.AppendUint16(raw, hello.Vers)
	raw = append(raw, hello.Random...)
	raw = append(raw, uint8(len(hello.SessionId)))
	raw = append(raw, hello.SessionId...)
	raw = binary.BigEndian.AppendUint16(raw, uint16(len(hello.CipherSuites)<<1))
	for _, suite := range hello.CipherSuites {
		raw = binary.BigEndian.AppendUint16(raw, suite)
	}
	raw = append(raw, uint8(len(hello.CompressionMethods)))
	raw = append(raw, hello.CompressionMethods...)

	trackedDataOff := -1
	if len(uconn.Extensions) > 0 {
		raw = binary.BigEndian.AppendUint16(raw, uint16(extensionsLen))
		pos := len(raw)
		if pos+extensionsLen > len(rawBuf) {
			putBuf(rawBuf)
			return -1, errors.New("utls: unexpected ClientHello length. Expected: " + strconv.Itoa(4+helloLen) +
				". Got: " + strconv.Itoa(pos+extensionsLen))
		}
		clear(rawBuf[pos : pos+extensionsLen])
		for i, ext := range uconn.Extensions {
			extLen := extLens[i]
			if pos+extLen > len(rawBuf) {
				putBuf(rawBuf)
				return -1, errors.New("utls: unexpected ClientHello length. Expected: " + strconv.Itoa(4+helloLen) +
					". Got: " + strconv.Itoa(pos+extLen))
			}
			if i == trackExtIdx {
				trackedDataOff = pos + 4
			}
			n, err := ext.Read(rawBuf[pos : pos+extLen])
			if err != nil && err != io.EOF {
				putBuf(rawBuf)
				return -1, err
			}
			pos += n
		}
		raw = rawBuf[:pos]
	}

	if len(raw) != helloLen+4 {
		putBuf(rawBuf)
		return -1, errors.New("utls: unexpected ClientHello length. Expected: " + strconv.Itoa(4+helloLen) +
			". Got: " + strconv.Itoa(len(raw)))
	}

	uconn.setRawHelloBuf(raw)
	return trackedDataOff, nil
}

func (uconn *UConn) takeRawHelloBufLocked() []byte {
	buf := uconn.rawHelloBuf
	uconn.rawHelloBuf = nil
	if buf != nil && uconn.HandshakeState.Hello != nil {
		if len(uconn.HandshakeState.Hello.Raw) > 0 &&
			&uconn.HandshakeState.Hello.Raw[0] == &buf[0] {
			uconn.HandshakeState.Hello.Raw = nil
		}
		if cached := uconn.HandshakeState.Hello.cachedPrivateHello; cached != nil &&
			len(cached.original) > 0 &&
			&cached.original[0] == &buf[0] {
			cached.original = nil
		}
	}
	return buf
}

func (uconn *UConn) releaseRawHelloBuf() {
	uconn.rawHelloMu.Lock()
	buf := uconn.takeRawHelloBufLocked()
	uconn.rawHelloMu.Unlock()
	if buf != nil {
		putBuf(buf)
	}
}

func (uconn *UConn) setRawHelloBuf(raw []byte) {
	uconn.rawHelloMu.Lock()
	old := uconn.takeRawHelloBufLocked()
	uconn.rawHelloBuf = raw
	if uconn.HandshakeState.Hello != nil {
		uconn.HandshakeState.Hello.Raw = raw
	}
	uconn.rawHelloMu.Unlock()
	if old != nil {
		putBuf(old)
	}
}

func (uconn *UConn) takeECHCtxLocked() *echClientContext {
	ech := uconn.echCtx
	uconn.echCtx = nil
	return ech
}

func (uconn *UConn) currentECHCtx() *echClientContext {
	uconn.rawHelloMu.Lock()
	ech := uconn.echCtx
	uconn.rawHelloMu.Unlock()
	return ech
}

func (uconn *UConn) setECHCtx(ech *echClientContext) {
	uconn.rawHelloMu.Lock()
	old := uconn.echCtx
	if old == ech {
		old = nil
	}
	uconn.echCtx = ech
	uconn.rawHelloMu.Unlock()
	if old != nil {
		old.releaseEncodedInner()
	}
}

func (uconn *UConn) releaseECHCtx() {
	uconn.rawHelloMu.Lock()
	old := uconn.takeECHCtxLocked()
	uconn.rawHelloMu.Unlock()
	if old != nil {
		old.releaseEncodedInner()
	}
}

func (uconn *UConn) enterHandshake() func() {
	uconn.rawHelloMu.Lock()
	uconn.inHandshake = true
	uconn.rawHelloMu.Unlock()
	return func() {
		var buf []byte
		var ech *echClientContext
		uconn.rawHelloMu.Lock()
		uconn.inHandshake = false
		if uconn.helloClosed {
			buf = uconn.takeRawHelloBufLocked()
			ech = uconn.takeECHCtxLocked()
		}
		uconn.rawHelloMu.Unlock()
		if buf != nil {
			putBuf(buf)
		}
		if ech != nil {
			ech.releaseEncodedInner()
		}
	}
}

func (uconn *UConn) Close() error {
	err := uconn.Conn.Close()
	var buf []byte
	var ech *echClientContext
	uconn.rawHelloMu.Lock()
	uconn.helloClosed = true
	if !uconn.inHandshake {
		buf = uconn.takeRawHelloBufLocked()
		ech = uconn.takeECHCtxLocked()
	}
	uconn.rawHelloMu.Unlock()
	if buf != nil {
		putBuf(buf)
	}
	if ech != nil {
		ech.releaseEncodedInner()
	}
	return err
}

// get current state of cipher and encrypt zeros to get keystream
func (uconn *UConn) GetOutKeystream(length int) ([]byte, error) {
	if length < 0 {
		return nil, errors.New("utls: negative keystream length")
	}
	zeros := make([]byte, length)

	uconn.out.Lock()
	defer uconn.out.Unlock()
	if outCipher, ok := uconn.out.cipher.(cipher.AEAD); ok {
		return outCipher.Seal(nil, uconn.out.seq[:], zeros, nil), nil
	}
	return nil, errors.New("could not convert OutCipher to cipher.AEAD")
}

// SetTLSVers sets min and max TLS version in all appropriate places.
// Function will use first non-zero version parsed in following order:
//  1. Provided minTLSVers, maxTLSVers
//  2. specExtensions may have SupportedVersionsExtension
//  3. [default] min = TLS 1.0, max = TLS 1.2
//
// Error is only returned if things are in clearly undesirable state
// to help user fix them.
func (uconn *UConn) SetTLSVers(minTLSVers, maxTLSVers uint16, specExtensions []TLSExtension) error {
	return uconn.setTLSVers(minTLSVers, maxTLSVers, specExtensions, true)
}

func (uconn *UConn) setTLSVers(minTLSVers, maxTLSVers uint16, specExtensions []TLSExtension, setHelloVersions bool) error {
	if minTLSVers == 0 && maxTLSVers == 0 {
		// if version is not set explicitly in the ClientHelloSpec, check the SupportedVersions extension
		supportedVersionsExtensionsPresent := 0
		for _, e := range specExtensions {
			switch ext := e.(type) {
			case *SupportedVersionsExtension:
				findVersionsInSupportedVersionsExtensions := func(versions []uint16) (uint16, uint16) {
					// returns (minVers, maxVers)
					minVers := uint16(0)
					maxVers := uint16(0)
					for _, vers := range versions {
						if isGREASEUint16(vers) {
							continue
						}
						if maxVers < vers || maxVers == 0 {
							maxVers = vers
						}
						if minVers > vers || minVers == 0 {
							minVers = vers
						}
					}
					return minVers, maxVers
				}

				supportedVersionsExtensionsPresent += 1
				minTLSVers, maxTLSVers = findVersionsInSupportedVersionsExtensions(ext.Versions)
				if minTLSVers == 0 && maxTLSVers == 0 {
					return fmt.Errorf("SupportedVersions extension has invalid Versions field")
				} // else: proceed
			}
		}
		switch supportedVersionsExtensionsPresent {
		case 0:
			// if mandatory for TLS 1.3 extension is not present, just default to 1.2
			minTLSVers = VersionTLS10
			maxTLSVers = VersionTLS12
		case 1:
		default:
			return fmt.Errorf("uconn.Extensions contains %v separate SupportedVersions extensions",
				supportedVersionsExtensionsPresent)
		}
	}

	if minTLSVers < VersionTLS10 || minTLSVers > VersionTLS13 {
		return fmt.Errorf("uTLS does not support 0x%X as min version", minTLSVers)
	}

	if maxTLSVers < VersionTLS10 || maxTLSVers > VersionTLS13 {
		return fmt.Errorf("uTLS does not support 0x%X as max version", maxTLSVers)
	}

	if minTLSVers > maxTLSVers {
		return fmt.Errorf("uTLS min version 0x%X exceeds max version 0x%X", minTLSVers, maxTLSVers)
	}

	if setHelloVersions {
		uconn.HandshakeState.Hello.SupportedVersions = makeSupportedVersions(minTLSVers, maxTLSVers)
	}
	if len(uconn.config.EncryptedClientHelloConfigList) == 0 {
		effectiveMin := minTLSVers
		if uconn.quic != nil && effectiveMin < VersionTLS13 {
			effectiveMin = VersionTLS13
		}
		if uconn.config.MinVersion != 0 && uconn.config.MinVersion > effectiveMin {
			effectiveMin = uconn.config.MinVersion
		}
		effectiveMax := maxTLSVers
		if uconn.config.MaxVersion != 0 && uconn.config.MaxVersion < effectiveMax {
			effectiveMax = uconn.config.MaxVersion
		}
		if effectiveMin > effectiveMax {
			return fmt.Errorf("uTLS effective min version 0x%X exceeds max version 0x%X", effectiveMin, effectiveMax)
		}
		uconn.utls.minVersion = effectiveMin
		uconn.utls.maxVersion = effectiveMax
	} else {
		effectiveMax := maxTLSVers
		if uconn.config.MaxVersion != 0 && uconn.config.MaxVersion < effectiveMax {
			effectiveMax = uconn.config.MaxVersion
		}
		if effectiveMax < VersionTLS13 {
			return fmt.Errorf("uTLS ECH requires TLS 1.3 support, but effective max version is 0x%X", effectiveMax)
		}
	}

	return nil
}

func (uconn *UConn) SetUnderlyingConn(c net.Conn) {
	uconn.Conn.conn = c
}

func (uconn *UConn) GetUnderlyingConn() net.Conn {
	return uconn.Conn.conn
}

// MakeConnWithCompleteHandshake allows to forge both server and client side TLS connections.
// Major Hack Alert.
func MakeConnWithCompleteHandshake(tcpConn net.Conn, version uint16, cipherSuite uint16, masterSecret []byte, clientRandom []byte, serverRandom []byte, isClient bool) *Conn {
	tlsConn := NewTLSConn(tcpConn, &Config{}, isClient)
	cs := cipherSuiteByID(cipherSuite)
	if cs != nil {
		// This is mostly borrowed from establishKeys()
		clientMAC, serverMAC, clientKey, serverKey, clientIV, serverIV :=
			keysFromMasterSecret(version, cs, masterSecret, clientRandom, serverRandom,
				cs.macLen, cs.keyLen, cs.ivLen)

		var clientCipher, serverCipher interface{}
		var clientHash, serverHash hash.Hash
		if cs.cipher != nil {
			clientCipher = cs.cipher(clientKey, clientIV, !isClient /* for reading */)
			clientHash = cs.mac(clientMAC)
			serverCipher = cs.cipher(serverKey, serverIV, isClient /* for reading */)
			serverHash = cs.mac(serverMAC)
		} else {
			clientCipher = cs.aead(clientKey, clientIV)
			serverCipher = cs.aead(serverKey, serverIV)
		}

		if isClient {
			tlsConn.in.prepareCipherSpec(version, serverCipher, serverHash)
			tlsConn.out.prepareCipherSpec(version, clientCipher, clientHash)
		} else {
			tlsConn.in.prepareCipherSpec(version, clientCipher, clientHash)
			tlsConn.out.prepareCipherSpec(version, serverCipher, serverHash)
		}

		// skip the handshake states
		tlsConn.isHandshakeComplete.Store(true)
		tlsConn.cipherSuite = cipherSuite
		tlsConn.haveVers = true
		tlsConn.vers = version

		// Update to the new cipher specs
		// and consume the finished messages
		tlsConn.in.changeCipherSpec()
		tlsConn.out.changeCipherSpec()

		tlsConn.in.incSeq()
		tlsConn.out.incSeq()

		return tlsConn
	} else {
		// TODO: Support TLS 1.3 Cipher Suites
		return nil
	}
}

func makeSupportedVersions(minVers, maxVers uint16) []uint16 {
	if minVers > maxVers {
		return nil
	}
	a := make([]uint16, maxVers-minVers+1)
	for i := range a {
		a[i] = maxVers - uint16(i)
	}
	return a
}

// Extending (*Conn).readHandshake() to support more customized handshake messages.
func (c *Conn) utlsHandshakeMessageType(msgType byte) (handshakeMessage, error) {
	switch msgType {
	case utlsTypeCompressedCertificate:
		return new(utlsCompressedCertificateMsg), nil
	case utlsTypeEncryptedExtensions:
		if c.isClient {
			return new(encryptedExtensionsMsg), nil
		} else {
			return new(utlsClientEncryptedExtensionsMsg), nil
		}
	default:
		return nil, errors.New("tls: unexpected handshake message type")
	}
}

// Extending (*Conn).connectionStateLocked()
func (c *Conn) utlsConnectionStateLocked(state *ConnectionState) {
	state.PeerApplicationSettings = c.utls.peerApplicationSettings
}

type utlsConnExtraFields struct {
	// Application Settings (ALPS)
	peerApplicationSettings      []byte
	localApplicationSettings     []byte
	applicationSettingsCodepoint uint16
	offeredALPSMask              uint8 // bit 0: 17513, bit 1: 17613
	offeredALPSOld               []string
	offeredALPSNew               []string

	sessionController *sessionController

	// Per-connection overrides derived from uTLS presets/extensions so shared
	// *Config instances are never mutated in place.
	minVersion            uint16
	maxVersion            uint16
	serverName            string
	serverNameSet         bool
	clientSessionCache    ClientSessionCache
	clientSessionCacheSet bool
}

func (c *Conn) effectiveClientSessionCache() ClientSessionCache {
	if c.utls.clientSessionCacheSet {
		return c.utls.clientSessionCache
	}
	if c.config == nil {
		return nil
	}
	return c.config.ClientSessionCache
}

func (c *Conn) effectiveServerName() string {
	if c.utls.serverNameSet {
		return c.utls.serverName
	}
	return c.config.ServerName
}

func (c *Conn) isEffectiveVersionSupported(isClient bool, v uint16) bool {
	if isClient && c.config != nil && len(c.config.EncryptedClientHelloConfigList) > 0 && v < VersionTLS13 {
		return false
	}
	if c.quic != nil && v != VersionTLS13 {
		return false
	}
	if c.config != nil && c.config.MinVersion != 0 && v < c.config.MinVersion {
		return false
	}
	if c.config != nil && c.config.MaxVersion != 0 && v > c.config.MaxVersion {
		return false
	}
	if c.utls.minVersion != 0 {
		if v < c.utls.minVersion {
			return false
		}
	} else if (c.config == nil || c.config.MinVersion == 0) && v < VersionTLS12 {
		if isClient {
			return false
		}
	}
	if c.utls.maxVersion != 0 && v > c.utls.maxVersion {
		return false
	}
	return true
}

func (c *Conn) appendEffectiveSupportedVersions(dst []uint16, isClient bool) []uint16 {
	for _, v := range supportedVersions {
		if c.isEffectiveVersionSupported(isClient, v) {
			dst = append(dst, v)
		}
	}
	return dst
}

func (c *Conn) effectiveSupportedVersions(isClient bool) []uint16 {
	return c.appendEffectiveSupportedVersions(make([]uint16, 0, len(supportedVersions)), isClient)
}

func (c *Conn) effectiveMaxSupportedVersion(isClient bool) uint16 {
	for _, v := range supportedVersions {
		if c.isEffectiveVersionSupported(isClient, v) {
			return v
		}
	}
	return 0
}

// Read reads data from the connection.
//
// As Read calls [Conn.Handshake], in order to prevent indefinite blocking a deadline
// must be set for both Read and [Conn.Write] before Read is called when the handshake
// has not yet completed. See [Conn.SetDeadline], [Conn.SetReadDeadline], and
// [Conn.SetWriteDeadline].
func (c *UConn) Read(b []byte) (int, error) {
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

	for c.input.Len() == 0 {
		if err := c.readRecord(); err != nil {
			return 0, err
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

	n, _ := c.input.Read(b)

	// If a close-notify alert is waiting, read it so that we can return (n,
	// EOF) instead of (n, nil), to signal to the HTTP response reading
	// goroutine that the connection is now closed. This eliminates a race
	// where the HTTP response reading goroutine would otherwise not observe
	// the EOF until its next read, by which time a client goroutine might
	// have already tried to reuse the HTTP connection for a new request.
	// See https://golang.org/cl/76400046 and https://golang.org/issue/3514
	if n != 0 && c.input.Len() == 0 && c.rawInput.Len() > 0 &&
		recordType(c.rawInput.Bytes()[0]) == recordTypeAlert {
		if err := c.readRecord(); err != nil {
			return n, err // will be io.EOF on closeNotify
		}
	}

	// Return the idle rawInput backing buffer to the pool once both c.input
	// (which slices rawInput's backing array) and c.rawInput are drained.
	// The rawInput BytesBuffer object identity stays unchanged for XTLS Vision.
	if c.input.Len() == 0 && c.rawInput.Len() == 0 {
		c.input.Reset(nil)
		c.rawInput.Reset()
	}

	return n, nil
}

// handleRenegotiation processes a HelloRequest handshake message.
func (c *UConn) handleRenegotiation() error {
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

	c.out.Lock()
	c.isHandshakeComplete.Store(false)
	c.out.Unlock()

	defer c.enterHandshake()()

	// [uTLS section begins]
	if c.ClientHelloID == HelloGolang {
		c.clientHelloBuildStatus = NotBuilt
	} else {
		if len(c.HandshakeState.Hello.Random) != 32 {
			c.HandshakeState.Hello.Random = make([]byte, 32)
		}
		if _, err := io.ReadFull(c.config.rand(), c.HandshakeState.Hello.Random); err != nil {
			c.handshakeErr = errors.New("tls: short read from Rand: " + err.Error())
			return c.handshakeErr
		}
		c.HandshakeState.Hello.SessionId = nil
		c.HandshakeState.Hello.SessionTicket = nil
		c.HandshakeState.Hello.PskIdentities = nil
		c.HandshakeState.Hello.PskBinders = nil
		c.HandshakeState.Session = nil
		c.sessionController.pskExtension = nil
		c.sessionController.state = NoSession

		var renegData []byte
		if c.secureRenegotiation {
			renegData = append([]byte(nil), c.clientFinished[:]...)
			c.HandshakeState.Hello.SecureRenegotiation = renegData
		} else {
			c.HandshakeState.Hello.SecureRenegotiation = nil
		}
		renegExtFound := false
		filteredExts := c.Extensions[:0]
		for _, ext := range c.Extensions {
			if _, isPSK := ext.(PreSharedKeyExtension); isPSK {
				continue
			}
			switch ext := ext.(type) {
			case *SessionTicketExtension:
				ext.Ticket = nil
				ext.Session = nil
				ext.Initialized = false
			case *RenegotiationInfoExtension:
				ext.RenegotiatedConnection = renegData
				renegExtFound = true
			}
			filteredExts = append(filteredExts, ext)
		}
		c.Extensions = filteredExts
		if c.secureRenegotiation {
			// RFC 5746 §3.5: renegotiation ClientHello must carry renegotiation_info
			// with client_verify_data and must not repeat TLS_EMPTY_RENEGOTIATION_INFO_SCSV.
			filteredSuites := c.HandshakeState.Hello.CipherSuites[:0]
			for _, suite := range c.HandshakeState.Hello.CipherSuites {
				if suite != scsvRenegotiation {
					filteredSuites = append(filteredSuites, suite)
				}
			}
			c.HandshakeState.Hello.CipherSuites = filteredSuites
			if !renegExtFound {
				renegExt := &RenegotiationInfoExtension{
					Renegotiation:          c.config.Renegotiation,
					RenegotiatedConnection: renegData,
				}
				insertAt := len(c.Extensions)
				for i, ext := range c.Extensions {
					if _, ok := ext.(*UtlsPaddingExtension); ok {
						insertAt = i
						break
					}
				}
				c.Extensions = append(c.Extensions[:insertAt], append([]TLSExtension{renegExt}, c.Extensions[insertAt:]...)...)
			}
		}
	}
	if c.handshakeErr = c.BuildHandshakeState(); c.handshakeErr != nil {
		return c.handshakeErr
	}
	// [uTLS section ends]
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
func (c *UConn) handlePostHandshakeMessage() error {
	if c.vers != VersionTLS13 {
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
