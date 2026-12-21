package tls

import (
	"context"
	"crypto/mlkem"
	"errors"
	"net"
	"sync"
	"testing"
	"time"
)

func TestDefaultCipherSuitesClipped(t *testing.T) {
	suites := defaultCipherSuites()
	if cap(suites) != len(suites) {
		t.Fatalf("defaultCipherSuites cap=%d != len=%d", cap(suites), len(suites))
	}
}

func TestMLKEMKeyShareExactBuffer(t *testing.T) {
	const wantSize = mlkem.EncapsulationKeySize768 + x25519PublicKeySize

	t.Run("stdlib_makeClientHello", func(t *testing.T) {
		c1, c2 := net.Pipe()
		defer c1.Close()
		defer c2.Close()
		c := Client(c1, &Config{ServerName: "example.com"})
		hello, _, _, err := c.makeClientHello()
		if err != nil {
			t.Fatalf("makeClientHello: %v", err)
		}
		found := false
		for _, ks := range hello.keyShares {
			if ks.group == X25519MLKEM768 {
				found = true
				if len(ks.data) != wantSize || cap(ks.data) != wantSize {
					t.Fatalf("X25519MLKEM768 keyShare len=%d cap=%d, want %d/%d", len(ks.data), cap(ks.data), wantSize, wantSize)
				}
			}
		}
		if !found {
			t.Fatal("X25519MLKEM768 key share not found")
		}
	})

	t.Run("utls_ApplyPreset", func(t *testing.T) {
		for _, curve := range []CurveID{X25519MLKEM768, X25519Kyber768Draft00} {
			c1, c2 := net.Pipe()
			defer c1.Close()
			defer c2.Close()
			uc := UClient(c1, &Config{ServerName: "example.com"}, HelloCustom)
			spec := ClientHelloSpec{
				TLSVersMin:   VersionTLS12,
				TLSVersMax:   VersionTLS13,
				CipherSuites: []uint16{TLS_AES_128_GCM_SHA256},
				Extensions: []TLSExtension{
					&SNIExtension{},
					&SupportedCurvesExtension{Curves: []CurveID{curve, X25519}},
					&KeyShareExtension{KeyShares: []KeyShare{{Group: curve}}},
					&SupportedVersionsExtension{Versions: []uint16{VersionTLS13}},
				},
			}
			if err := uc.ApplyPreset(&spec); err != nil {
				t.Fatalf("ApplyPreset(%v): %v", curve, err)
			}
			ksExt := uc.Extensions[2].(*KeyShareExtension)
			data := ksExt.KeyShares[0].Data
			if len(data) != wantSize || cap(data) != wantSize {
				t.Fatalf("%v KeyShare Data len=%d cap=%d, want %d/%d", curve, len(data), cap(data), wantSize, wantSize)
			}
		}
	})
}

func TestHandshakeContextAfterFuncRaceAndSemantics(t *testing.T) {
	runCases := func(t *testing.T, makeClient func(net.Conn) interface {
		HandshakeContext(context.Context) error
		SetDeadline(time.Time) error
		Close() error
	}) {
		t.Run("already_canceled", func(t *testing.T) {
			c1, c2 := net.Pipe()
			defer c2.Close()
			cli := makeClient(c1)
			ctx, cancel := context.WithCancel(context.Background())
			cancel()
			err := cli.HandshakeContext(ctx)
			if !errors.Is(err, context.Canceled) {
				t.Fatalf("got err=%v, want context.Canceled", err)
			}
		})

		t.Run("cancel_during_handshake", func(t *testing.T) {
			c1, c2 := net.Pipe()
			defer c2.Close()
			cli := makeClient(c1)
			ctx, cancel := context.WithCancel(context.Background())
			go func() {
				// Drain ClientHello so handshake blocks waiting for ServerHello.
				buf := make([]byte, 4096)
				_, _ = c2.Read(buf)
				cancel()
			}()
			err := cli.HandshakeContext(ctx)
			if !errors.Is(err, context.Canceled) {
				t.Fatalf("got err=%v, want context.Canceled", err)
			}
		})

		t.Run("concurrent_deadline_and_cancel", func(t *testing.T) {
			for i := 0; i < 20; i++ {
				c1, c2 := net.Pipe()
				cli := makeClient(c1)
				ctx, cancel := context.WithCancel(context.Background())
				var wg sync.WaitGroup
				wg.Add(2)
				go func() {
					defer wg.Done()
					buf := make([]byte, 4096)
					_ = c2.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
					_, _ = c2.Read(buf)
					_ = cli.SetDeadline(time.Now())
				}()
				go func() {
					defer wg.Done()
					time.Sleep(time.Millisecond)
					cancel()
				}()
				err := cli.HandshakeContext(ctx)
				wg.Wait()
				_ = c2.Close()
				if err == nil {
					t.Fatal("expected error from canceled/timed-out handshake, got nil")
				}
			}
		})

		t.Run("cancel_after_complete_keeps_conn_open", func(t *testing.T) {
			c1, c2 := net.Pipe()
			defer c1.Close()
			defer c2.Close()

			srvCfg := testConfig.Clone()
			srv := Server(c2, srvCfg)
			srvErr := make(chan error, 1)
			go func() {
				if err := srv.Handshake(); err != nil {
					srvErr <- err
					return
				}
				buf := make([]byte, 4)
				_, err := srv.Read(buf)
				srvErr <- err
			}()

			cli := makeClient(c1)
			ctx, cancel := context.WithCancel(context.Background())
			if err := cli.HandshakeContext(ctx); err != nil {
				cancel()
				t.Fatalf("HandshakeContext failed: %v", err)
			}
			// Cancel context after handshake completes: connection must remain usable.
			cancel()
			if rw, ok := cli.(net.Conn); ok {
				if _, err := rw.Write([]byte("ping")); err != nil {
					t.Fatalf("Write after post-handshake cancel failed: %v", err)
				}
			}
			if err := <-srvErr; err != nil {
				t.Fatalf("server error: %v", err)
			}
		})
	}

	t.Run("Conn", func(t *testing.T) {
		runCases(t, func(nc net.Conn) interface {
			HandshakeContext(context.Context) error
			SetDeadline(time.Time) error
			Close() error
		} {
			return Client(nc, &Config{ServerName: "example.com", InsecureSkipVerify: true})
		})
	})

	t.Run("UConn", func(t *testing.T) {
		runCases(t, func(nc net.Conn) interface {
			HandshakeContext(context.Context) error
			SetDeadline(time.Time) error
			Close() error
		} {
			return UClient(nc, &Config{ServerName: "example.com", InsecureSkipVerify: true}, HelloChrome_Auto)
		})
	})
}
