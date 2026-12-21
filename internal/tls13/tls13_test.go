package tls13

import (
	"bytes"
	"crypto"
	"crypto/sha256"
	"crypto/sha512"
	"hash"
	"testing"

	"github.com/refraction-networking/utls/internal/hkdf"
)

func TestNoPSKPrecomputedConstants(t *testing.T) {
	cases := []struct {
		name        string
		hash        crypto.Hash
		newHash     func() hash.Hash
		wantEarly   []byte
		wantDerived []byte
	}{
		{
			name:        "SHA256",
			hash:        crypto.SHA256,
			newHash:     sha256.New,
			wantEarly:   noPSKEarlySecretSHA256[:],
			wantDerived: noPSKEarlyDerivedSHA256[:],
		},
		{
			name:        "SHA384",
			hash:        crypto.SHA384,
			newHash:     sha512.New384,
			wantEarly:   noPSKEarlySecretSHA384[:],
			wantDerived: noPSKEarlyDerivedSHA384[:],
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			zeros := make([]byte, tc.hash.Size())
			dynEarly := hkdf.Extract(tc.hash, zeros, nil)
			if !bytes.Equal(tc.wantEarly, dynEarly) {
				t.Fatalf("precomputed earlySecret mismatch:\n got %x\nwant %x", tc.wantEarly, dynEarly)
			}

			emptyDigest := tc.newHash().Sum(nil)
			dynDerived := hkdf.ExpandTLS13Label(tc.hash, dynEarly, "derived", emptyDigest, tc.hash.Size())
			if !bytes.Equal(tc.wantDerived, dynDerived) {
				t.Fatalf("precomputed derived mismatch:\n got %x\nwant %x", tc.wantDerived, dynDerived)
			}

			es := NewEarlySecret(tc.hash, nil)
			if !bytes.Equal(es.Secret(), dynEarly) {
				t.Fatalf("NewEarlySecret(nil).Secret() mismatch:\n got %x\nwant %x", es.Secret(), dynEarly)
			}
			if !bytes.Equal(es.derived, dynDerived) {
				t.Fatalf("NewEarlySecret(nil).derived mismatch:\n got %x\nwant %x", es.derived, dynDerived)
			}
		})
	}
}

func TestBatchedKeyScheduleEquivalence(t *testing.T) {
	hashes := []struct {
		name    string
		hash    crypto.Hash
		newHash func() hash.Hash
	}{
		{"SHA256", crypto.SHA256, sha256.New},
		{"SHA384", crypto.SHA384, sha512.New384},
	}

	for _, hc := range hashes {
		for _, withPSK := range []bool{false, true} {
			for _, withShared := range []bool{true, false} {
				name := hc.name
				if withPSK {
					name += "_PSK"
				} else {
					name += "_NoPSK"
				}
				if !withShared {
					name += "_NilShared"
				}
				t.Run(name, func(t *testing.T) {
					var psk []byte
					if withPSK {
						psk = bytes.Repeat([]byte{0x42}, hc.hash.Size())
					}
					var shared []byte
					if withShared {
						shared = bytes.Repeat([]byte{0x77}, 32)
					}

					tr := hc.newHash()
					tr.Write([]byte("ClientHello||ServerHello"))

					es := NewEarlySecret(hc.hash, psk)

					// Reference unbatched path.
					hs := es.HandshakeSecret(shared)
					wantClientHS := hs.ClientHandshakeTrafficSecret(tr)
					wantServerHS := hs.ServerHandshakeTrafficSecret(tr)
					wantMaster := hs.MasterSecret()

					// Batched handshake path.
					gotClientHS, gotServerHS, gotMaster := es.DeriveHandshakeSecrets(shared, tr)
					if !bytes.Equal(gotClientHS, wantClientHS) {
						t.Fatalf("clientHandshakeSecret mismatch:\n got %x\nwant %x", gotClientHS, wantClientHS)
					}
					if !bytes.Equal(gotServerHS, wantServerHS) {
						t.Fatalf("serverHandshakeSecret mismatch:\n got %x\nwant %x", gotServerHS, wantServerHS)
					}
					if !bytes.Equal(gotMaster.Secret(), wantMaster.Secret()) {
						t.Fatalf("masterSecret mismatch:\n got %x\nwant %x", gotMaster.Secret(), wantMaster.Secret())
					}

					// Advance transcript through ServerFinished.
					tr.Write([]byte("EncryptedExtensions||Certificate||CertificateVerify||Finished"))

					wantClientApp := wantMaster.ClientApplicationTrafficSecret(tr)
					wantServerApp := wantMaster.ServerApplicationTrafficSecret(tr)
					wantExp := wantMaster.ExporterMasterSecret(tr)

					gotClientApp, gotServerApp, gotExp := gotMaster.ApplicationAndExporterSecrets(tr)
					if !bytes.Equal(gotClientApp, wantClientApp) {
						t.Fatalf("clientAppSecret mismatch:\n got %x\nwant %x", gotClientApp, wantClientApp)
					}
					if !bytes.Equal(gotServerApp, wantServerApp) {
						t.Fatalf("serverAppSecret mismatch:\n got %x\nwant %x", gotServerApp, wantServerApp)
					}
					if !bytes.Equal(TestingOnlyExporterSecret(gotExp), TestingOnlyExporterSecret(wantExp)) {
						t.Fatalf("exporterMasterSecret mismatch:\n got %x\nwant %x", TestingOnlyExporterSecret(gotExp), TestingOnlyExporterSecret(wantExp))
					}
				})
			}
		}
	}
}
