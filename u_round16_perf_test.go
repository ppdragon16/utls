package tls

import (
	"bytes"
	"crypto"
	"crypto/sha256"
	"crypto/sha512"
	"io"
	"reflect"
	"testing"
)

func TestRound16PooledHashPutRejectsSHA512AndSHA224(t *testing.T) {
	// sha512.New() shares *sha512.Digest with sha512.New384(), and
	// sha256.New224() shares *sha256.Digest with sha256.New(). Neither may
	// enter the SHA-256 / SHA-384 pools.
	for range 16 {
		PooledHashPut(sha512.New())
		PooledHashPut(sha512.New512_256())
		PooledHashPut(sha256.New224())
	}
	for range 16 {
		h384 := PooledHashNew(crypto.SHA384)
		if h384.Size() != sha512.Size384 {
			t.Fatalf("sha384HashPool returned hash with size %d, want %d", h384.Size(), sha512.Size384)
		}
		PooledHashPut(h384)

		h256 := PooledHashNew(crypto.SHA256)
		if h256.Size() != sha256.Size {
			t.Fatalf("sha256HashPool returned hash with size %d, want %d", h256.Size(), sha256.Size)
		}
		PooledHashPut(h256)
	}
}

func TestRound16PresetSlabParity(t *testing.T) {
	cases := []struct {
		name       string
		id         ClientHelloID
		fn         func() *ClientHelloSpec
		wantMin    uint16
		wantMax    uint16
		wantSuites int
		wantExts   int
	}{
		{"Firefox_120", HelloFirefox_120, newFirefox120PresetSpec, VersionTLS12, VersionTLS13, 17, 15},
		{"Safari_16_0", HelloSafari_16_0, newSafari160PresetSpec, VersionTLS10, VersionTLS13, 21, 16},
		{"IOS_14", HelloIOS_14, newIOS14PresetSpec, 0, 0, 27, 15},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			want, err := UTLSIdToSpec(tc.id)
			if err != nil {
				t.Fatalf("UTLSIdToSpec(%v): %v", tc.id, err)
			}
			got := tc.fn()
			if want.TLSVersMin != tc.wantMin || want.TLSVersMax != tc.wantMax {
				t.Fatalf("TLS version mismatch: got [%x,%x], want [%x,%x]",
					want.TLSVersMin, want.TLSVersMax, tc.wantMin, tc.wantMax)
			}
			if len(want.CipherSuites) != tc.wantSuites || len(want.Extensions) != tc.wantExts {
				t.Fatalf("shape mismatch: suites=%d (want %d), exts=%d (want %d)",
					len(want.CipherSuites), tc.wantSuites, len(want.Extensions), tc.wantExts)
			}
			if !reflect.DeepEqual(got.CipherSuites, want.CipherSuites) {
				t.Fatalf("CipherSuites mismatch: got %v, want %v", got.CipherSuites, want.CipherSuites)
			}
			if !bytes.Equal(got.CompressionMethods, want.CompressionMethods) {
				t.Fatalf("CompressionMethods mismatch: got %x, want %x", got.CompressionMethods, want.CompressionMethods)
			}
			if &got.CipherSuites[0] == &want.CipherSuites[0] {
				t.Fatalf("UTLSIdToSpec(%v) aliased CipherSuites slice across calls", tc.id)
			}
			for i := range want.Extensions {
				if gp, ok := got.Extensions[i].(*UtlsPaddingExtension); ok {
					wp, wok := want.Extensions[i].(*UtlsPaddingExtension)
					if !wok {
						t.Fatalf("ext[%d] type mismatch: got %T, want %T", i, got.Extensions[i], want.Extensions[i])
					}
					if (gp.GetPaddingLen == nil) != (wp.GetPaddingLen == nil) || gp.PaddingLen != wp.PaddingLen || gp.WillPad != wp.WillPad {
						t.Fatalf("ext[%d] padding mismatch", i)
					}
					continue
				}
				if !reflect.DeepEqual(got.Extensions[i], want.Extensions[i]) {
					t.Fatalf("ext[%d] (%T) mismatch:\ngot:  %#v\nwant: %#v", i, want.Extensions[i], got.Extensions[i], want.Extensions[i])
				}
			}
		})
	}
}

type customTestTransportParam struct {
	id  uint64
	val []byte
}

func (c customTestTransportParam) ID() uint64    { return c.id }
func (c customTestTransportParam) Value() []byte { return c.val }

func TestRound16QUICTransportParametersZeroAllocMarshal(t *testing.T) {
	grease := &GREASETransportParameter{Length: 8}
	for range 64 {
		id := grease.GetGREASEID()
		if !grease.IsGREASEID(id) {
			t.Fatalf("GetGREASEID returned invalid GREASE ID %d", id)
		}
	}
	var vi VersionInformation
	for range 64 {
		v := vi.GetGREASEVersion()
		if v&0x0f0f0f0f != 0x0a0a0a0a {
			t.Fatalf("GetGREASEVersion returned invalid GREASE version %#08x", v)
		}
	}

	tps := TransportParameters{
		MaxIdleTimeout(30000),
		MaxUDPPayloadSize(1472),
		InitialMaxData(1048576),
		InitialMaxStreamDataBidiLocal(262144),
		InitialMaxStreamDataBidiRemote(262144),
		InitialMaxStreamDataUni(262144),
		InitialMaxStreamsBidi(100),
		InitialMaxStreamsUni(100),
		MaxAckDelay(25),
		&DisableActiveMigration{},
		ActiveConnectionIDLimit(4),
		InitialSourceConnectionID{1, 2, 3, 4},
		&VersionInformation{
			ChoosenVersion:    VERSION_1,
			AvailableVersions: []uint32{VERSION_1, VERSION_2, VERSION_GREASE},
		},
		PaddingTransportParameter{0, 0, 0},
		MaxDatagramFrameSize(65536),
		&GREASEQUICBit{},
		&FakeQUICTransportParameter{Id: 0x3127, Val: []byte("test")},
		grease,
		customTestTransportParam{id: 0x4242, val: []byte{0xaa, 0xbb}},
	}

	ext := &QUICTransportParametersExtension{TransportParameters: tps}
	wire := tps.Marshal()
	if got := ext.Len(); got != 4+len(wire) {
		t.Fatalf("Len() = %d, want %d", got, 4+len(wire))
	}
	buf := make([]byte, ext.Len())
	n, err := ext.Read(buf)
	if err != io.EOF || n != len(buf) {
		t.Fatalf("Read() = (%d, %v), want (%d, io.EOF)", n, err, len(buf))
	}
	if !bytes.Equal(buf[4:], wire) {
		t.Fatalf("Read payload mismatch:\ngot:  %x\nwant: %x", buf[4:], wire)
	}
}
