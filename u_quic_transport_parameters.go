package tls

import (
	"crypto/rand"
	"encoding/binary"
	"sync/atomic"

	"github.com/refraction-networking/utls/internal/quicvarint"
)

const (
	// RFC IDs
	max_idle_timeout                    uint64 = 0x1
	max_udp_payload_size                uint64 = 0x3
	initial_max_data                    uint64 = 0x4
	initial_max_stream_data_bidi_local  uint64 = 0x5
	initial_max_stream_data_bidi_remote uint64 = 0x6
	initial_max_stream_data_uni         uint64 = 0x7
	initial_max_streams_bidi            uint64 = 0x8
	initial_max_streams_uni             uint64 = 0x9
	max_ack_delay                       uint64 = 0xb
	disable_active_migration            uint64 = 0xc
	active_connection_id_limit          uint64 = 0xe
	initial_source_connection_id        uint64 = 0xf
	version_information                 uint64 = 0x11 // RFC 9368
	padding                             uint64 = 0x15
	max_datagram_frame_size             uint64 = 0x20 // RFC 9221
	grease_quic_bit                     uint64 = 0x2ab2

	// Legacy IDs from draft
	version_information_legacy uint64 = 0xff73db // draft-ietf-quic-version-negotiation-13 and early
)

type marshalingTransportParameter interface {
	marshaledLen() int
	appendMarshal(dst []byte) []byte
}

func varintParamLen(id, val uint64) int {
	vLen := uint64(quicvarint.Len(val))
	return int(quicvarint.Len(id)) + int(quicvarint.Len(vLen)) + int(vLen)
}

func appendVarintParam(dst []byte, id, val uint64) []byte {
	vLen := uint64(quicvarint.Len(val))
	dst = quicvarint.Append(dst, id)
	dst = quicvarint.Append(dst, vLen)
	return quicvarint.Append(dst, val)
}

func bytesParamLen(id uint64, val []byte) int {
	return int(quicvarint.Len(id)) + int(quicvarint.Len(uint64(len(val)))) + len(val)
}

func appendBytesParam(dst []byte, id uint64, val []byte) []byte {
	dst = quicvarint.Append(dst, id)
	dst = quicvarint.Append(dst, uint64(len(val)))
	return append(dst, val...)
}

type TransportParameters []TransportParameter

func (tps TransportParameters) marshaledLen() int {
	total := 0
	for _, tp := range tps {
		if mp, ok := tp.(marshalingTransportParameter); ok {
			total += mp.marshaledLen()
			continue
		}
		val := tp.Value()
		total += bytesParamLen(tp.ID(), val)
	}
	return total
}

func (tps TransportParameters) appendMarshal(dst []byte) []byte {
	for _, tp := range tps {
		if mp, ok := tp.(marshalingTransportParameter); ok {
			dst = mp.appendMarshal(dst)
			continue
		}
		val := tp.Value()
		dst = appendBytesParam(dst, tp.ID(), val)
	}
	return dst
}

func (tps TransportParameters) Marshal() []byte {
	n := tps.marshaledLen()
	if n == 0 {
		return nil
	}
	return tps.appendMarshal(make([]byte, 0, n))
}

// TransportParameter represents a QUIC transport parameter.
//
// Caller will write the following to the wire:
//
//	var b []byte
//	b = quicvarint.Append(b, ID())
//	b = quicvarint.Append(b, len(Value()))
//	b = append(b, Value())
//
// Therefore Value() should return the exact bytes to be written to the wire AFTER the length field,
// i.e., the bytes MAY be a Variable Length Integer per RFC depending on the type of the transport
// parameter, but MUST NOT including the length field unless the parameter is defined so.
type TransportParameter interface {
	ID() uint64
	Value() []byte
}

type GREASETransportParameter struct {
	IdOverride    uint64 // if set to a valid GREASE ID, use this instead of randomly generated one.
	Length        uint16 // if len(ValueOverride) == 0, will generate random data of this size.
	ValueOverride []byte // if len(ValueOverride) > 0, use this instead of random bytes.
}

const (
	GREASE_MAX_MULTIPLIER = (0x3FFFFFFFFFFFFFFF - 27) / 31
)

// IsGREASEID returns true if id is a valid GREASE ID for
// transport parameters.
func (GREASETransportParameter) IsGREASEID(id uint64) bool {
	return id >= 27 && id <= quicvarint.Max && (id-27)%31 == 0
}

// GetGREASEID returns a random valid GREASE ID for transport parameters.
func (GREASETransportParameter) GetGREASEID() uint64 {
	var buf [8]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return 27
	}
	return 27 + (binary.LittleEndian.Uint64(buf[:])%GREASE_MAX_MULTIPLIER)*31
}

func (g *GREASETransportParameter) ID() uint64 {
	if !g.IsGREASEID(g.IdOverride) {
		g.IdOverride = g.GetGREASEID()
	}
	return g.IdOverride
}

func (g *GREASETransportParameter) Value() []byte {
	if len(g.ValueOverride) == 0 {
		g.ValueOverride = make([]byte, g.Length)
		rand.Read(g.ValueOverride)
	}
	return g.ValueOverride
}

func (g *GREASETransportParameter) marshaledLen() int {
	id := g.ID()
	valLen := len(g.ValueOverride)
	if valLen == 0 {
		valLen = int(g.Length)
	}
	return int(quicvarint.Len(id)) + int(quicvarint.Len(uint64(valLen))) + valLen
}

func (g *GREASETransportParameter) appendMarshal(dst []byte) []byte {
	val := g.Value()
	return appendBytesParam(dst, g.ID(), val)
}

type MaxIdleTimeout uint64 // in milliseconds

func (MaxIdleTimeout) ID() uint64 {
	return max_idle_timeout
}

func (m MaxIdleTimeout) Value() []byte {
	return quicvarint.Append([]byte{}, uint64(m))
}

func (m MaxIdleTimeout) marshaledLen() int {
	return varintParamLen(max_idle_timeout, uint64(m))
}

func (m MaxIdleTimeout) appendMarshal(dst []byte) []byte {
	return appendVarintParam(dst, max_idle_timeout, uint64(m))
}

type MaxUDPPayloadSize uint64

func (MaxUDPPayloadSize) ID() uint64 {
	return max_udp_payload_size
}

func (m MaxUDPPayloadSize) Value() []byte {
	return quicvarint.Append([]byte{}, uint64(m))
}

func (m MaxUDPPayloadSize) marshaledLen() int {
	return varintParamLen(max_udp_payload_size, uint64(m))
}

func (m MaxUDPPayloadSize) appendMarshal(dst []byte) []byte {
	return appendVarintParam(dst, max_udp_payload_size, uint64(m))
}

type InitialMaxData uint64

func (InitialMaxData) ID() uint64 {
	return initial_max_data
}

func (i InitialMaxData) Value() []byte {
	return quicvarint.Append([]byte{}, uint64(i))
}

func (i InitialMaxData) marshaledLen() int {
	return varintParamLen(initial_max_data, uint64(i))
}

func (i InitialMaxData) appendMarshal(dst []byte) []byte {
	return appendVarintParam(dst, initial_max_data, uint64(i))
}

type InitialMaxStreamDataBidiLocal uint64

func (InitialMaxStreamDataBidiLocal) ID() uint64 {
	return initial_max_stream_data_bidi_local
}

func (i InitialMaxStreamDataBidiLocal) Value() []byte {
	return quicvarint.Append([]byte{}, uint64(i))
}

func (i InitialMaxStreamDataBidiLocal) marshaledLen() int {
	return varintParamLen(initial_max_stream_data_bidi_local, uint64(i))
}

func (i InitialMaxStreamDataBidiLocal) appendMarshal(dst []byte) []byte {
	return appendVarintParam(dst, initial_max_stream_data_bidi_local, uint64(i))
}

type InitialMaxStreamDataBidiRemote uint64

func (InitialMaxStreamDataBidiRemote) ID() uint64 {
	return initial_max_stream_data_bidi_remote
}

func (i InitialMaxStreamDataBidiRemote) Value() []byte {
	return quicvarint.Append([]byte{}, uint64(i))
}

func (i InitialMaxStreamDataBidiRemote) marshaledLen() int {
	return varintParamLen(initial_max_stream_data_bidi_remote, uint64(i))
}

func (i InitialMaxStreamDataBidiRemote) appendMarshal(dst []byte) []byte {
	return appendVarintParam(dst, initial_max_stream_data_bidi_remote, uint64(i))
}

type InitialMaxStreamDataUni uint64

func (InitialMaxStreamDataUni) ID() uint64 {
	return initial_max_stream_data_uni
}

func (i InitialMaxStreamDataUni) Value() []byte {
	return quicvarint.Append([]byte{}, uint64(i))
}

func (i InitialMaxStreamDataUni) marshaledLen() int {
	return varintParamLen(initial_max_stream_data_uni, uint64(i))
}

func (i InitialMaxStreamDataUni) appendMarshal(dst []byte) []byte {
	return appendVarintParam(dst, initial_max_stream_data_uni, uint64(i))
}

type InitialMaxStreamsBidi uint64

func (InitialMaxStreamsBidi) ID() uint64 {
	return initial_max_streams_bidi
}

func (i InitialMaxStreamsBidi) Value() []byte {
	return quicvarint.Append([]byte{}, uint64(i))
}

func (i InitialMaxStreamsBidi) marshaledLen() int {
	return varintParamLen(initial_max_streams_bidi, uint64(i))
}

func (i InitialMaxStreamsBidi) appendMarshal(dst []byte) []byte {
	return appendVarintParam(dst, initial_max_streams_bidi, uint64(i))
}

type InitialMaxStreamsUni uint64

func (InitialMaxStreamsUni) ID() uint64 {
	return initial_max_streams_uni
}

func (i InitialMaxStreamsUni) Value() []byte {
	return quicvarint.Append([]byte{}, uint64(i))
}

func (i InitialMaxStreamsUni) marshaledLen() int {
	return varintParamLen(initial_max_streams_uni, uint64(i))
}

func (i InitialMaxStreamsUni) appendMarshal(dst []byte) []byte {
	return appendVarintParam(dst, initial_max_streams_uni, uint64(i))
}

type MaxAckDelay uint64

func (MaxAckDelay) ID() uint64 {
	return max_ack_delay
}

func (m MaxAckDelay) Value() []byte {
	return quicvarint.Append([]byte{}, uint64(m))
}

func (m MaxAckDelay) marshaledLen() int {
	return varintParamLen(max_ack_delay, uint64(m))
}

func (m MaxAckDelay) appendMarshal(dst []byte) []byte {
	return appendVarintParam(dst, max_ack_delay, uint64(m))
}

type DisableActiveMigration struct{}

func (*DisableActiveMigration) ID() uint64 {
	return disable_active_migration
}

// Its Value MUST ALWAYS be empty.
func (*DisableActiveMigration) Value() []byte {
	return []byte{}
}

func (*DisableActiveMigration) marshaledLen() int {
	return int(quicvarint.Len(disable_active_migration)) + 1
}

func (*DisableActiveMigration) appendMarshal(dst []byte) []byte {
	dst = quicvarint.Append(dst, disable_active_migration)
	return append(dst, 0)
}

type ActiveConnectionIDLimit uint64

func (ActiveConnectionIDLimit) ID() uint64 {
	return active_connection_id_limit
}

func (a ActiveConnectionIDLimit) Value() []byte {
	return quicvarint.Append([]byte{}, uint64(a))
}

func (a ActiveConnectionIDLimit) marshaledLen() int {
	return varintParamLen(active_connection_id_limit, uint64(a))
}

func (a ActiveConnectionIDLimit) appendMarshal(dst []byte) []byte {
	return appendVarintParam(dst, active_connection_id_limit, uint64(a))
}

type InitialSourceConnectionID []byte // if empty, will be set to the Connection ID used for the Initial packet.

func (InitialSourceConnectionID) ID() uint64 {
	return initial_source_connection_id
}

func (i InitialSourceConnectionID) Value() []byte {
	return []byte(i)
}

func (i InitialSourceConnectionID) marshaledLen() int {
	return bytesParamLen(initial_source_connection_id, i)
}

func (i InitialSourceConnectionID) appendMarshal(dst []byte) []byte {
	return appendBytesParam(dst, initial_source_connection_id, i)
}

type VersionInformation struct {
	ChoosenVersion    uint32
	AvailableVersions []uint32 // Also known as "Other Versions" in early drafts.

	LegacyID bool // If true, use the legacy-assigned ID (0xff73db) instead of the RFC-assigned one (0x11).

	// greaseVersion caches the lazily generated GREASE version so repeated
	// serializations (e.g. TLS 1.3 HelloRetryRequest) emit identical bytes.
	greaseVersion uint32
}

const (
	VERSION_NEGOTIATION uint32 = 0x00000000 // rfc9000
	VERSION_1           uint32 = 0x00000001 // rfc9000
	VERSION_2           uint32 = 0x6b3343cf // rfc9369

	VERSION_GREASE uint32 = 0x0a0a0a0a // -> 0x?a?a?a?a
)

func (v *VersionInformation) ID() uint64 {
	if v.LegacyID {
		return version_information_legacy
	}
	return version_information
}

func (v *VersionInformation) resolveGREASEVersion(slot int) uint32 {
	base := atomic.LoadUint32(&v.greaseVersion)
	if base == 0 {
		candidate := v.GetGREASEVersion()
		if atomic.CompareAndSwapUint32(&v.greaseVersion, 0, candidate) {
			base = candidate
		} else {
			base = atomic.LoadUint32(&v.greaseVersion)
		}
	}
	if slot == 0 {
		return base
	}
	return ((base + uint32(slot)*0x10101010) & 0xf0f0f0f0) | 0x0a0a0a0a
}

func (v *VersionInformation) appendValue(dst []byte) []byte {
	dst = binary.BigEndian.AppendUint32(dst, v.ChoosenVersion)
	greaseSlot := 0
	for _, version := range v.AvailableVersions {
		if version != VERSION_GREASE {
			dst = binary.BigEndian.AppendUint32(dst, version)
		} else {
			dst = binary.BigEndian.AppendUint32(dst, v.resolveGREASEVersion(greaseSlot))
			greaseSlot++
		}
	}
	return dst
}

func (v *VersionInformation) Value() []byte {
	return v.appendValue(make([]byte, 0, 4*(1+len(v.AvailableVersions))))
}

func (v *VersionInformation) marshaledLen() int {
	valLen := 4 * (1 + len(v.AvailableVersions))
	return int(quicvarint.Len(v.ID())) + int(quicvarint.Len(uint64(valLen))) + valLen
}

func (v *VersionInformation) appendMarshal(dst []byte) []byte {
	valLen := uint64(4 * (1 + len(v.AvailableVersions)))
	dst = quicvarint.Append(dst, v.ID())
	dst = quicvarint.Append(dst, valLen)
	return v.appendValue(dst)
}

func (*VersionInformation) GetGREASEVersion() uint32 {
	var buf [4]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return VERSION_GREASE
	}
	return (binary.LittleEndian.Uint32(buf[:]) & 0xf0f0f0f0) | 0x0a0a0a0a // all GREASE versions are in 0x?a?a?a?a
}

type PaddingTransportParameter []byte

func (PaddingTransportParameter) ID() uint64 {
	return padding
}

func (p PaddingTransportParameter) Value() []byte {
	return p
}

func (p PaddingTransportParameter) marshaledLen() int {
	return bytesParamLen(padding, p)
}

func (p PaddingTransportParameter) appendMarshal(dst []byte) []byte {
	return appendBytesParam(dst, padding, p)
}

type MaxDatagramFrameSize uint64

func (MaxDatagramFrameSize) ID() uint64 {
	return max_datagram_frame_size
}

func (m MaxDatagramFrameSize) Value() []byte {
	return quicvarint.Append([]byte{}, uint64(m))
}

func (m MaxDatagramFrameSize) marshaledLen() int {
	return varintParamLen(max_datagram_frame_size, uint64(m))
}

func (m MaxDatagramFrameSize) appendMarshal(dst []byte) []byte {
	return appendVarintParam(dst, max_datagram_frame_size, uint64(m))
}

type GREASEQUICBit struct{}

func (*GREASEQUICBit) ID() uint64 {
	return grease_quic_bit
}

// Its Value MUST ALWAYS be empty.
func (*GREASEQUICBit) Value() []byte {
	return []byte{}
}

func (*GREASEQUICBit) marshaledLen() int {
	return int(quicvarint.Len(grease_quic_bit)) + 1
}

func (*GREASEQUICBit) appendMarshal(dst []byte) []byte {
	dst = quicvarint.Append(dst, grease_quic_bit)
	return append(dst, 0)
}

type FakeQUICTransportParameter struct {
	Id  uint64
	Val []byte
}

func (f *FakeQUICTransportParameter) ID() uint64 {
	if f.Id == 0 {
		panic("it is not allowed to use a FakeQUICTransportParameter without setting the ID")
	}
	return f.Id
}

func (f *FakeQUICTransportParameter) Value() []byte {
	return f.Val
}

func (f *FakeQUICTransportParameter) marshaledLen() int {
	return bytesParamLen(f.ID(), f.Val)
}

func (f *FakeQUICTransportParameter) appendMarshal(dst []byte) []byte {
	return appendBytesParam(dst, f.ID(), f.Val)
}
